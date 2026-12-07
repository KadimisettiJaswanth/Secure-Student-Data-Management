"""Gas: logging every read individually vs. anchoring Merkle batches (results chart for the report).

Sends real transactions to the Layer 2 chain (Hardhat), so start it and deploy first.

    cd backend
    python -m scripts.gas_batching

Writes docs/results/gas_batching.csv and docs/results/gas_batching.png.
"""
import asyncio
import csv
import logging
import uuid
from pathlib import Path

logging.disable(logging.WARNING)
from app.services import merkle  # noqa: E402
from app.services.chain_service import ChainClient  # noqa: E402

SIZES = [1, 10, 25, 50, 100, 200]
RESULTS = Path(__file__).resolve().parents[2] / "docs" / "results"


async def main():
    chain = ChainClient()
    status = await chain.status()
    if status["layer2"] != "ok":
        print(f"Layer 2 not ready: {status['layer2']}")
        await chain.close()
        return
    subject, record = "0x" + "11" * 32, "0x" + "22" * 32
    rows = []
    for n in SIZES:
        individual = 0
        for _ in range(n):
            individual += (await chain.log_access(uuid.uuid4(), subject, record, 1, 0, 0)).gas_used

        leaves = [merkle.leaf_hash(["bytes32"], ["0x" + uuid.uuid4().hex.rjust(64, "0")]) for _ in range(n)]
        levels = merkle.build(leaves)
        batch_id, tx = await chain.anchor_batch(merkle.root(levels), n)
        # Prove the last entry inside the contract, as an auditor would
        proven = await chain.verify_batch_entry(batch_id, leaves[-1], merkle.proof(levels, n - 1))
        assert proven, "on-chain Merkle proof failed"

        rows.append({
            "reads": n,
            "individual_total_gas": individual,
            "batched_total_gas": tx.gas_used,
            "individual_gas_per_read": round(individual / n),
            "batched_gas_per_read": round(tx.gas_used / n),
            "saving_pct": round(100 * (1 - tx.gas_used / individual), 1),
            "proof_hashes": len(merkle.proof(levels, n - 1)),
        })
        r = rows[-1]
        print(f"{n:>4} reads: individual {r['individual_total_gas']:>11,} gas | batch {r['batched_total_gas']:>7,} gas "
              f"| per read {r['individual_gas_per_read']:>7,} vs {r['batched_gas_per_read']:>6,} | saving {r['saving_pct']}% "
              f"| proof {r['proof_hashes']} hashes, verified on-chain")

    RESULTS.mkdir(parents=True, exist_ok=True)
    with open(RESULTS / "gas_batching.csv", "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=rows[0].keys())
        writer.writeheader()
        writer.writerows(rows)

    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    fig, ax = plt.subplots(figsize=(7.5, 4.2))
    labels = [str(r["reads"]) for r in rows]
    x = range(len(rows))
    ax.bar([i - 0.2 for i in x], [r["individual_gas_per_read"] for r in rows], 0.4, label="logged individually", color="#9a6cf2")
    ax.bar([i + 0.2 for i in x], [r["batched_gas_per_read"] for r in rows], 0.4, label="Merkle batch", color="#34d399")
    ax.set(xticks=list(x), xticklabels=labels, xlabel="Reads per batch", ylabel="Gas per read (Layer 2)",
           title="Layer 2 audit cost per read: individual vs. Merkle batching")
    ax.set_yscale("log")
    ax.legend(loc="upper center", bbox_to_anchor=(0.5, -0.17), ncol=2, frameon=False)
    ax.grid(axis="y", alpha=0.3)
    fig.tight_layout()
    fig.savefig(RESULTS / "gas_batching.png", dpi=150)
    print(f"\nSaved {RESULTS / 'gas_batching.csv'} and gas_batching.png")
    await chain.close()


if __name__ == "__main__":
    asyncio.run(main())
