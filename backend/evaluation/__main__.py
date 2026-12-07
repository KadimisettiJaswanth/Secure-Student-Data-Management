"""Runs the evaluation and writes the results to docs/results/ (CSV, PNG, evaluation_summary.md).

Needs everything running: Postgres + MinIO (docker compose), both chains with the contracts
deployed (start-chains.bat), and the trained model. It starts its own API process for the load
test (port 8010), so the dev server on 8000 can stay up.

    cd backend
    python -m evaluation              # everything (about 10 minutes)
    python -m evaluation gas risk     # only some parts
    python -m evaluation all --keep   # keep the evaluation users and records afterwards

Parts: gas, risk, authorization, integrity, auth, latency, audit (audit runs last: it checks
every request the other parts made).
"""
import asyncio
import logging
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

logging.disable(logging.WARNING)

from evaluation import audit, auth_security, authorization, common, gas_and_risk, integrity, latency  # noqa: E402

PARTS = ["gas", "risk", "authorization", "integrity", "auth", "latency", "audit"]
BACKEND = Path(__file__).resolve().parents[1]


def _gas() -> dict:
    # Refresh the batching comparison on the deployed contracts, then the per-operation table
    subprocess.run([sys.executable, "-m", "scripts.gas_batching"], cwd=BACKEND, check=True,
                   stdout=subprocess.DEVNULL)
    return gas_and_risk.measure_gas()


async def main(parts: list[str], keep: bool) -> None:
    results = {}
    runners = {
        "gas": lambda: asyncio.to_thread(_gas),
        "risk": lambda: asyncio.to_thread(gas_and_risk.risk_metrics),
        "authorization": authorization.run, "integrity": integrity.run, "auth": auth_security.run,
        "latency": latency.run, "audit": audit.run,
    }
    try:
        for part in parts:
            started = time.perf_counter()
            print(f"- {part} ...", flush=True)
            results[part] = await runners[part]()
            print(f"  done in {time.perf_counter() - started:.0f} s", flush=True)
    finally:
        if not keep:
            removed = await common.cleanup()
            print(f"Removed evaluation data: {removed}")
        await common.close()

    previous = common.RESULTS / "evaluation_results.json"
    if previous.exists() and set(parts) != set(PARTS):  # partial run: keep the other parts' results
        import json
        results = json.loads(previous.read_text(encoding="utf-8")).get("results", {}) | results
    common.save_json("evaluation_results.json", {"generated_at": datetime.now(timezone.utc), "results": results})
    path = write_summary(results)
    print(f"\nSummary: {path}")


def _fmt(n, digits=0):
    return "—" if n is None else f"{n:,.{digits}f}"


def write_summary(r: dict) -> Path:
    lines = ["# Evaluation results", "",
             f"Generated {datetime.now().strftime('%Y-%m-%d %H:%M')} by `python -m evaluation` "
             "(backend). Every number below comes from the CSV files next to this one.", "",
             "| Metric (from the abstract) | Target | Measured | Met |", "|---|---|---|---|"]

    def row(metric, target, measured, met):
        lines.append(f"| {metric} | {target} | {measured} | {'✅' if met else '❌'} |")

    if a := r.get("authorization"):
        row("Authorization accuracy", "100% match", f"{a['correct']}/{a['cases']} cases ({a['accuracy']:.1%})",
            a["accuracy"] == 1)
    if k := r.get("risk"):
        x = k["xgboost"]
        row("Risk-classification performance", "F1 ≥ 0.90 (synthetic data)",
            f"F1 {x['f1']:.3f}, precision {x['precision']:.3f}, recall {x['recall']:.3f}, ROC-AUC {x['roc_auc']:.3f}",
            x["f1"] >= 0.90)
    if lat := r.get("latency"):
        row("Access latency", "p95 < 500 ms at 10/50/100 users",
            f"worst p95 of allowed reads {_fmt(lat['worst_allow_p95_ms'])} ms", (lat["worst_allow_p95_ms"] or 1e9) < 500)
    if i := r.get("integrity"):
        n = i["tampered_objects"] + i["tampered_db_hashes"]
        row("Integrity verification success", "100% detected",
            f"job {i['job_detection_rate']:.0%} ({n} tampered), on read {i['read_detection_rate']:.0%}, "
            f"false positives {i['job_false_positives']}", i["job_detection_rate"] == 1 and i["job_false_positives"] == 0)
    if au := r.get("audit"):
        row("Audit completeness", "100%", f"{au['verified_on_layer2']}/{au['entries']} entries verified on Layer 2",
            au["completeness"] == 1)
    if s := r.get("auth"):
        row("Authentication security", "all blocked", f"{s['blocked']}/{s['attacks']} attacks blocked", s["all_blocked"])
    if g := r.get("gas"):
        ops = g["operations"]
        row("Blockchain transaction cost", "lower than the base paper",
            f"grant {ops['grantAccess']:,} vs 82,933; read {ops['logAccess']:,} vs 431,747", g["grant_below_paper"]
            and g["read_below_paper"])

    if a := r.get("authorization"):
        lines += ["", "## Authorization accuracy", "",
                  f"{a['cases']} cases: every role × record type × own/other department × advisee × grant state "
                  "(none, active, revoked, expired) for reads, plus every role × record type × student for uploads, "
                  "run through the real pipeline on the real chains. Expected outcomes are written independently "
                  "of the implementation (`evaluation/authorization.py`).", "",
                  "| Expected → decided | Cases |", "|---|---|"]
        lines += [f"| {k.replace('->', ' → ')} | {v} |" for k, v in a["confusion"].items()]
        lines += ["", "Correct by grant state: " + ", ".join(f"{k} {v}" for k, v in a["by_grant_state"].items()), "",
                  "Reads that Layer 1 permitted, as finally decided by the risk engine: "
                  + ", ".join(f"{k} {v}" for k, v in a["permitted_reads_final_decision"].items())
                  + ". (Each subject opens up to 36 records within minutes, which the model rightly treats as "
                    "bulk access.)"]
        if a["mismatches"]:
            lines += ["", "Mismatches:", ""] + [f"- {m}" for m in a["mismatches"]]

    if k := r.get("risk"):
        lines += ["", "## Risk classification (held-out test set, days 71–90)", "",
                  "| Model | Precision | Recall | F1 | ROC-AUC | PR-AUC |", "|---|---|---|---|---|---|"]
        lines += [f"| {name} | {m['precision']:.3f} | {m['recall']:.3f} | {m['f1']:.3f} | {m['roc_auc']:.3f} | "
                  f"{m['pr_auc']:.3f} |" for name, m in k["models"].items()]
        d = k["decisions_pct"]
        lines += ["", f"Decisions with the tuned cut-offs: attacks {d['attack']['deny']:.1f}% denied, "
                      f"{d['attack']['step_up']:.1f}% stepped up, {d['attack']['allow']:.1f}% allowed; normal requests "
                      f"{d['normal']['allow']:.1f}% allowed, {d['normal']['step_up']:.1f}% stepped up, "
                      f"{d['normal']['deny']:.2f}% denied. Trained on synthetic data (`ml/generate_data.py`)."]

    if lat := r.get("latency"):
        lines += ["", "## Access latency (Locust)", "",
                  f"Each level ran {lat['run_time_per_level']} with its own students opening their records (1–3 s "
                  "between requests), against a separate API process with the real chains, database, object "
                  "storage and XGBoost + SHAP. Client-side times, by outcome:", "",
                  "| Users | Outcome | Requests | p50 ms | p95 ms | p99 ms | Req/s |", "|---|---|---|---|---|---|---|"]
        lines += [f"| {x['users']} | {x['outcome']} | {x['requests']} | {_fmt(x['p50_ms'])} | {_fmt(x['p95_ms'])} | "
                  f"{_fmt(x['p99_ms'])} | {x['requests_per_s']} |" for x in lat["client_side"]]
        if lat["server_side"]:
            lines += ["", "Time inside the pipeline (server side, allowed reads):", "",
                      "| Users | Reads | Count | p50 ms | p95 ms |", "|---|---|---|---|---|"]
            lines += [f"| {x['users']} | {x['allowed_reads']} | {x['count']} | {_fmt(x['p50_ms'], 1)} | "
                      f"{_fmt(x['p95_ms'], 1)} |" for x in lat["server_side"]]
        lines += ["", f"Errors: {lat['errors']}. Allowed share of all requests: "
                      f"{_fmt((lat['allowed_share'] or 0) * 100, 1)}%."]

    if i := r.get("integrity"):
        lines += ["", "## Integrity verification", "",
                  "| Tampering | Cases | Caught by the 10-minute job | Blocked when opened |", "|---|---|---|---|",
                  f"| One byte of the stored ciphertext flipped | {i['tampered_objects']} | {i['job_detected_objects']} | "
                  f"{i['read_blocked_objects']} |",
                  f"| Hash in the database replaced | {i['tampered_db_hashes']} | {i['job_detected_db_hashes']} | "
                  f"{i['read_blocked_db_hashes']} |",
                  f"| Untouched (control) | {i['controls']} | {i['job_false_positives']} false alarms | "
                  f"{i['read_controls_served']} served normally |"]

    if au := r.get("audit"):
        lines += ["", "## Audit completeness", "",
                  f"Every request made during this evaluation ({au['entries']}), after the load test, checked on "
                  "Layer 2: individually logged reads against the hash stored by `logAccess` "
                  "(`verifyAccessLog`), batched reads by their Merkle proof (`verifyBatchEntry`), uploads by their "
                  "transaction receipt.", "", "| Entry type | Count |", "|---|---|"]
        lines += [f"| {k} | {v} |" for k, v in sorted(au["outcomes"].items())]
        lines += ["", "Limitation: an upload that Layer 1 refuses is rejected before a record exists, so it is "
                      "not written to the access log or Layer 2."]

    if s := r.get("auth"):
        lines += ["", "## Authentication security", "", "| Attack | Blocked | Result |", "|---|---|---|"]
        lines += [f"| {x['attack']} | {'yes' if x['blocked'] else 'NO'} | {x['detail']} |" for x in s["results"]]

    if g := r.get("gas"):
        lines += ["", "## Blockchain transaction cost", "",
                  "Storage packing (small fields share one 32-byte slot) and storing only what the contract "
                  "needs to decide, with the rest in indexed events, cut the cost of every write:", "",
                  "| Operation | Before | After | Saving |", "|---|---|---|---|"]
        lines += [f"| {op} | {_fmt(g['before'].get(op))} | {gas:,} | "
                  f"{(str(round(100 * (1 - gas / g['before'][op]), 1)) + '%') if g['before'].get(op) else '—'} |"
                  for op, gas in g["operations"].items()]
        lines += ["", "Against the base paper:", "", "| Operation | Base paper | This project | Note |", "|---|---|---|---|"]
        lines += [f"| {c['operation']} | {c['base_paper']:,} | {c['ours']:,} | {c['note']} |" for c in g["vs_base_paper"]]
        lines += ["", "Charts: `eval_gas.png`, `gas_batching.png`."]

    path = common.RESULTS / "evaluation_summary.md"
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


if __name__ == "__main__":
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    selected = PARTS if not args or args == ["all"] else [p for p in PARTS if p in args]
    asyncio.run(main(selected, keep="--keep" in sys.argv))
