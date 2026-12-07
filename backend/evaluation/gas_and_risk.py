"""Blockchain transaction cost (vs. the base paper) and risk-classification performance.

Gas: contracts/scripts/gas-table.js deploys fresh contracts and measures every operation on a
first (cold-storage) write. The "before" column is the same script run on the contracts before
the storage-packing optimisation (docs/results/gas_operations_before.json).

Base paper (Delgado-von-Eitzen et al., IEEE Access 2025, Table 1 and Section VI):
  granting access on-chain            82,933 gas
  listing a user's grants on-chain   621,025 gas (loops over arrays)
  reading data, single chain          46,958 gas
  reading data across chains (IBC)   176,114 + 255,633 = 431,747 gas
"""
import csv
import json
import os
import subprocess
from pathlib import Path

from evaluation import common

CONTRACTS = Path(__file__).resolve().parents[2] / "contracts"
PAPER = {"grant": 82_933, "list_grants": 621_025, "read_single_chain": 46_958, "read_cross_chain": 176_114 + 255_633}


def measure_gas() -> dict:
    out = common.TMP / "gas_operations_after.json"
    common.TMP.mkdir(parents=True, exist_ok=True)
    subprocess.run("npx hardhat run scripts/gas-table.js", cwd=CONTRACTS, shell=True, check=True,
                   env=os.environ | {"GAS_OUT": str(out)}, stdout=subprocess.DEVNULL)
    after = json.loads(out.read_text())
    before_file = common.RESULTS / "gas_operations_before.json"
    before = json.loads(before_file.read_text()) if before_file.exists() else {}
    common.save_json("gas_operations_after.json", after)

    rows = [{"operation": op, "before_optimisation": before.get(op, ""), "after_optimisation": gas,
             "saving_pct": round(100 * (1 - gas / before[op]), 1) if before.get(op) else ""}
            for op, gas in after.items()]
    common.write_csv("eval_gas_operations.csv", rows)

    batch = {}
    batching_csv = common.RESULTS / "gas_batching.csv"
    if batching_csv.exists():
        with open(batching_csv, encoding="utf-8") as f:
            batch = {int(r["reads"]): r for r in csv.DictReader(f)}
    # One anchor per AUDIT_BATCH_SIZE (20) reads; use a steady-state anchor from the batching run
    # (the first anchor on a fresh contract also pays for creating the batch counter)
    anchor = int(next(iter(batch.values()))["batched_total_gas"]) if batch else after["anchorBatch"]
    batch20 = anchor / 20
    comparison = [
        {"operation": "Grant access", "base_paper": PAPER["grant"], "ours": after["grantAccess"],
         "note": "grantAccess on Layer 1"},
        {"operation": "List a user's grants", "base_paper": PAPER["list_grants"], "ours": 0,
         "note": "read from AccessGranted events; no transaction"},
        {"operation": "Authorized read (cross-chain in the paper)", "base_paper": PAPER["read_cross_chain"],
         "ours": after["logAccess"], "note": "checkAccess is a free view call + logAccess on Layer 2"},
        {"operation": "Authorized read, low sensitivity (Merkle batch of 20)", "base_paper": PAPER["read_cross_chain"],
         "ours": round(batch20), "note": "anchorBatch shared by 20 reads"},
    ]
    if 200 in batch:
        comparison.append({"operation": "Authorized read, low sensitivity (Merkle batch of 200)",
                           "base_paper": PAPER["read_cross_chain"], "ours": int(batch[200]["batched_gas_per_read"]),
                           "note": "measured by scripts/gas_batching.py"})
    common.write_csv("eval_gas_vs_base_paper.csv", comparison)
    _chart(rows, comparison)
    return {"operations": after, "before": before, "vs_base_paper": comparison,
            "grant_below_paper": after["grantAccess"] < PAPER["grant"],
            "read_below_paper": after["logAccess"] < PAPER["read_cross_chain"]}


def _chart(rows: list[dict], comparison: list[dict]) -> None:
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    fig, (left, right) = plt.subplots(1, 2, figsize=(12, 4.6))
    ops = [r["operation"] for r in rows if r["before_optimisation"]]
    x = range(len(ops))
    left.bar([i - 0.2 for i in x], [r["before_optimisation"] for r in rows if r["before_optimisation"]], 0.4,
             label="before packing", color="#9a6cf2")
    left.bar([i + 0.2 for i in x], [r["after_optimisation"] for r in rows if r["before_optimisation"]], 0.4,
             label="after packing", color="#34d399")
    left.axhline(PAPER["grant"], color="#64748b", linestyle="--", linewidth=1)
    left.text(len(ops) - 0.5, PAPER["grant"] * 1.03, "base paper grant: 82,933", ha="right", fontsize=8, color="#475569")
    left.set(xticks=list(x), ylabel="Gas", title="Gas per contract operation")
    left.set_xticklabels(ops, rotation=35, ha="right", fontsize=8)
    left.legend(frameon=False, fontsize=8)
    left.grid(axis="y", alpha=0.3)

    labels = ["Grant", "Read\n(individual log)", "Read\n(batch of 20)"]
    paper = [PAPER["grant"], PAPER["read_cross_chain"], PAPER["read_cross_chain"]]
    ours = [comparison[0]["ours"], comparison[2]["ours"], comparison[3]["ours"]]
    x = range(len(labels))
    right.bar([i - 0.2 for i in x], paper, 0.4, label="base paper", color="#94a3b8")
    right.bar([i + 0.2 for i in x], ours, 0.4, label="this project", color="#6d72f5")
    for i, (p, o) in enumerate(zip(paper, ours)):
        right.text(i + 0.2, o * 1.15, f"{o:,}", ha="center", fontsize=8)
        right.text(i - 0.2, p * 1.15, f"{p:,}", ha="center", fontsize=8, color="#475569")
    right.set_yscale("log")
    right.set(xticks=list(x), ylabel="Gas (log scale)", title="Against the base paper")
    right.set_xticklabels(labels, fontsize=9)
    right.legend(frameon=False, fontsize=8, loc="upper right")
    right.grid(axis="y", alpha=0.3)
    fig.tight_layout()
    fig.savefig(common.RESULTS / "eval_gas.png", dpi=150)
    plt.close(fig)


def risk_metrics() -> dict:
    """From the held-out test set of Part 8 (ml/train.py: days 71-90, never seen in training)."""
    with open(common.RESULTS / "risk_model_comparison.csv", encoding="utf-8") as f:
        models = {r["model"]: {k: float(v) for k, v in r.items() if k != "model"} for r in csv.DictReader(f)}
    with open(common.RESULTS / "risk_decisions.csv", encoding="utf-8") as f:
        decisions = {r["label"]: {k: float(v) for k, v in r.items() if k != "label"} for r in csv.DictReader(f)}
    return {"models": models, "xgboost": models["XGBoost"], "decisions_pct": decisions}
