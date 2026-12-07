"""Numbers for the security centre: decisions over time, the risk score distribution, the most
common risk reasons, decisions per role, pipeline latency and how entries reached Layer 2."""
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.models import AccessRequest, Alert, AuditBatch
from app.models.record import AccessDecision

RISK_BINS = 10
MAX_ROWS = 50_000
DECISIONS = [d.value for d in AccessDecision]


def _percentile(values: list[float], q: float) -> float | None:
    if not values:
        return None
    values = sorted(values)
    return round(values[min(len(values) - 1, int(q * len(values)))], 1)


async def security_stats(session: AsyncSession, days: int) -> dict:
    today = datetime.now(timezone.utc).date()
    since = datetime.combine(today - timedelta(days=days - 1), datetime.min.time(), timezone.utc)
    rows = list(await session.scalars(
        select(AccessRequest).options(selectinload(AccessRequest.user))
        .where(AccessRequest.created_at >= since, AccessRequest.action == "read")
        .order_by(AccessRequest.created_at.desc()).limit(MAX_ROWS)
    ))

    per_day = {today - timedelta(days=i): Counter() for i in range(days)}
    per_role: dict[str, Counter] = defaultdict(Counter)
    bins = [Counter() for _ in range(RISK_BINS)]
    reasons, modes = Counter(), Counter()
    latencies: list[float] = []
    for row in rows:
        decision = AccessDecision(row.decision).value
        day = row.created_at.astimezone(timezone.utc).date()
        if day in per_day:
            per_day[day][decision] += 1
        per_role[row.user.role.value][decision] += 1
        modes[row.l2_mode] += 1
        if row.risk_score is not None:
            bins[min(RISK_BINS - 1, int(row.risk_score * RISK_BINS))][decision] += 1
        for reason in row.risk_reasons or []:
            reasons[reason] += 1
        if decision == "allow" and row.latency_ms is not None:
            latencies.append(row.latency_ms)

    totals = Counter()
    for counter in per_role.values():
        totals.update(counter)

    open_alerts = dict((await session.execute(
        select(Alert.kind, func.count()).where(Alert.resolved_at.is_(None)).group_by(Alert.kind))).all())
    batches, batch_gas, batched_entries = (await session.execute(
        select(func.count(), func.coalesce(func.sum(AuditBatch.gas_used), 0), func.coalesce(func.sum(AuditBatch.count), 0))
        .where(AuditBatch.anchored_at >= since))).one()

    return {
        "days": days,
        "since": since,
        "totals": {d: totals[d] for d in DECISIONS} | {"all": sum(totals.values())},
        "per_day": [{"date": day.isoformat(), **{d: per_day[day][d] for d in DECISIONS}} for day in sorted(per_day)],
        "per_role": [{"role": role, **{d: c[d] for d in DECISIONS}} for role, c in sorted(per_role.items())],
        "risk_histogram": [
            {"from": i / RISK_BINS, "to": (i + 1) / RISK_BINS, **{d: bins[i][d] for d in DECISIONS}}
            for i in range(RISK_BINS)
        ],
        "top_reasons": [{"reason": r, "count": n} for r, n in reasons.most_common(8)],
        "latency_ms": {"p50": _percentile(latencies, 0.5), "p95": _percentile(latencies, 0.95), "samples": len(latencies)},
        "layer2": {"individual": modes["individual"], "pending": modes["pending"], "batched": modes["batched"],
                   "batches": batches, "batch_gas": int(batch_gas), "batched_entries": int(batched_entries)},
        "open_alerts": open_alerts,
        "truncated": len(rows) == MAX_ROWS,
    }
