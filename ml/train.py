"""Train, compare and export the risk model.

    python ml/generate_data.py    (once, creates ml/data/access_events.csv)
    python ml/train.py

Method (from the build plan):
  - Split by time: days 1-70 train, days 71-90 test. A random split would leak the future.
  - Inside the training days, hyperparameters are tuned with time-ordered cross-validation
    (TimeSeriesSplit). Days 61-70 are the validation days: models trained on days 1-60 choose
    their classification threshold there (best F1, for every model alike) and XGBoost's
    allow / step-up / deny cut-offs. The final models are refit on days 1-70.
  - XGBoost uses scale_pos_weight for the class imbalance and monotone constraints from domain
    knowledge (features.py); Logistic Regression and Random
    Forest are trained on the same split as baselines.
  - Reported on the held-out test days: precision, recall, F1, ROC-AUC, PR-AUC, confusion matrix.
  - Explanations are exact TreeSHAP values from XGBoost (pred_contribs), the same values the
    shap package computes for tree models.

Outputs: ml/models/risk.json + risk_meta.json (loaded by the backend) and tables/charts in docs/results/.
"""
import itertools
import json
import time
from datetime import datetime, timezone
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402
import pandas as pd  # noqa: E402
import xgboost as xgb  # noqa: E402
from sklearn.ensemble import RandomForestClassifier  # noqa: E402
from sklearn.linear_model import LogisticRegression  # noqa: E402
from sklearn.metrics import (  # noqa: E402
    average_precision_score, confusion_matrix, f1_score, precision_recall_curve, precision_score,
    recall_score, roc_auc_score, roc_curve,
)
from sklearn.model_selection import TimeSeriesSplit  # noqa: E402
from sklearn.pipeline import make_pipeline  # noqa: E402
from sklearn.preprocessing import StandardScaler  # noqa: E402

from features import FEATURE_COLUMNS, MONOTONE_CONSTRAINTS, to_matrix  # noqa: E402

ROOT = Path(__file__).resolve().parent
DATA = ROOT / "data" / "access_events.csv"
MODELS = ROOT / "models"
RESULTS = ROOT.parent / "docs" / "results"
TRAIN_LAST_DAY, VALID_FIRST_DAY = 70, 61
SEED = 42
MAX_STEP_UP_RATE = 0.03  # at most 3% of normal requests may be asked for a code
MIN_DENY_PRECISION = 0.98  # at least 98% of denied requests must be real attacks

GRID = {"max_depth": [3, 5], "learning_rate": [0.05, 0.1], "n_estimators": [200, 400], "min_child_weight": [1, 5]}


def metrics(y, score, threshold=0.5) -> dict:
    pred = (score >= threshold).astype(int)
    tn, fp, fn, tp = confusion_matrix(y, pred, labels=[0, 1]).ravel()
    return {
        "precision": precision_score(y, pred, zero_division=0), "recall": recall_score(y, pred),
        "f1": f1_score(y, pred), "roc_auc": roc_auc_score(y, score), "pr_auc": average_precision_score(y, score),
        "tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp),
    }


def xgb_model(params: dict, pos_weight: float) -> xgb.XGBClassifier:
    return xgb.XGBClassifier(**params, scale_pos_weight=pos_weight, monotone_constraints=MONOTONE_CONSTRAINTS,
                             tree_method="hist", eval_metric="aucpr", n_jobs=-1, random_state=SEED)


def tune(X, y) -> tuple[dict, pd.DataFrame]:
    """Time-ordered CV on the training days, scored by PR-AUC (the right metric for rare attacks)."""
    folds = TimeSeriesSplit(n_splits=3)
    rows = []
    for values in itertools.product(*GRID.values()):
        params = dict(zip(GRID, values))
        scores = []
        for fit_idx, val_idx in folds.split(X):
            pos_weight = (y.iloc[fit_idx] == 0).sum() / max((y.iloc[fit_idx] == 1).sum(), 1)
            model = xgb_model(params, pos_weight).fit(X.iloc[fit_idx], y.iloc[fit_idx])
            scores.append(average_precision_score(y.iloc[val_idx], model.predict_proba(X.iloc[val_idx])[:, 1]))
        rows.append({**params, "cv_pr_auc": float(np.mean(scores))})
        print(f"  {params} -> PR-AUC {rows[-1]['cv_pr_auc']:.4f}")
    table = pd.DataFrame(rows).sort_values("cv_pr_auc", ascending=False)
    best = table.iloc[0][list(GRID)].to_dict()
    best = {k: (int(v) if k != "learning_rate" else float(v)) for k, v in best.items()}
    return best, table


GRID_T = np.round(np.arange(0.01, 1.0, 0.01), 2)


def best_f1_threshold(y, score) -> float:
    return float(max(GRID_T, key=lambda t: f1_score(y, score >= t)))


def tune_thresholds(y, score) -> dict:
    """allow_below: the lowest cut-off that asks at most MAX_STEP_UP_RATE of normal requests for a
    code (a friction budget), so as many attacks as possible are stopped within that budget.
    deny_from: the lowest cut-off above it where >= MIN_DENY_PRECISION of denials are real attacks."""
    y, score = np.asarray(y), np.asarray(score)
    normal = score[y == 0]
    allow_below = float(min(t for t in GRID_T if (normal >= t).mean() <= MAX_STEP_UP_RATE))
    deny = [t for t in GRID_T if t > allow_below and (score >= t).sum() > 0
            and precision_score(y, score >= t, zero_division=0) >= MIN_DENY_PRECISION]
    deny_from = float(min(deny)) if deny else 0.9
    return {"allow_below": allow_below, "deny_from": max(deny_from, round(allow_below + 0.05, 2))}


def decisions(score, th) -> np.ndarray:
    return np.where(score < th["allow_below"], "allow", np.where(score >= th["deny_from"], "deny", "step_up"))


def explain(booster: xgb.Booster, X: pd.DataFrame) -> np.ndarray:
    """TreeSHAP contributions (log-odds); last column is the bias."""
    return booster.predict(xgb.DMatrix(X), pred_contribs=True)


def latency(booster: xgb.Booster, row: pd.DataFrame, runs=500) -> dict:
    arr = row.to_numpy(dtype=np.float32)
    booster.inplace_predict(arr)  # warm-up
    score_ms, explain_ms = [], []
    for _ in range(runs):
        t = time.perf_counter()
        booster.inplace_predict(arr)
        score_ms.append((time.perf_counter() - t) * 1000)
        t = time.perf_counter()
        booster.predict(xgb.DMatrix(arr, feature_names=FEATURE_COLUMNS), pred_contribs=True)
        explain_ms.append((time.perf_counter() - t) * 1000)
    return {"score_mean_ms": float(np.mean(score_ms)), "score_p95_ms": float(np.percentile(score_ms, 95)),
            "score_plus_shap_mean_ms": float(np.mean(np.add(score_ms, explain_ms))),
            "score_plus_shap_p95_ms": float(np.percentile(np.add(score_ms, explain_ms), 95))}


def charts(y_test, scores: dict, xgb_cm, shap_imp: pd.Series, by_scenario: pd.DataFrame):
    fig, (a, b) = plt.subplots(1, 2, figsize=(11, 4.5))
    for name, s in scores.items():
        fpr, tpr, _ = roc_curve(y_test, s)
        a.plot(fpr, tpr, label=f"{name} (AUC {roc_auc_score(y_test, s):.3f})")
        p, r, _ = precision_recall_curve(y_test, s)
        b.plot(r, p, label=f"{name} (AP {average_precision_score(y_test, s):.3f})")
    a.plot([0, 1], [0, 1], "--", color="#bbb")
    a.set(title="ROC curve (test days 71-90)", xlabel="False positive rate", ylabel="True positive rate")
    b.set(title="Precision-recall curve (test days 71-90)", xlabel="Recall", ylabel="Precision")
    for ax in (a, b):
        ax.legend(loc="lower right" if ax is a else "lower left", fontsize=8)
        ax.grid(alpha=0.3)
    fig.tight_layout()
    fig.savefig(RESULTS / "risk_roc_pr.png", dpi=150)
    plt.close(fig)

    fig, ax = plt.subplots(figsize=(4.2, 3.8))
    ax.imshow(xgb_cm, cmap="Blues")
    for (i, j), v in np.ndenumerate(xgb_cm):
        ax.text(j, i, f"{v:,}", ha="center", va="center", color="white" if v > xgb_cm.max() / 2 else "black")
    ax.set(xticks=[0, 1], yticks=[0, 1], xticklabels=["normal", "risky"], yticklabels=["normal", "risky"],
           xlabel="Predicted", ylabel="Actual", title="XGBoost confusion matrix")
    fig.tight_layout()
    fig.savefig(RESULTS / "risk_confusion_matrix.png", dpi=150)
    plt.close(fig)

    fig, ax = plt.subplots(figsize=(7, 5))
    top = shap_imp.sort_values().tail(15)
    ax.barh(top.index, top.values, color="#6d72f5")
    ax.set(title="Mean |SHAP value| per feature (test set)", xlabel="Mean absolute contribution (log-odds)")
    fig.tight_layout()
    fig.savefig(RESULTS / "risk_shap_importance.png", dpi=150)
    plt.close(fig)

    fig, ax = plt.subplots(figsize=(8, 4.5))
    by_scenario[["allow", "step_up", "deny"]].plot.barh(stacked=True, ax=ax, color=["#34d399", "#fbbf24", "#f87171"])
    ax.set(title="Decisions per scenario (test days, % of events)", xlabel="% of events", ylabel="")
    ax.legend(loc="lower right", fontsize=8)
    fig.tight_layout()
    fig.savefig(RESULTS / "risk_decisions_by_scenario.png", dpi=150)
    plt.close(fig)


def main():
    MODELS.mkdir(exist_ok=True)
    RESULTS.mkdir(parents=True, exist_ok=True)
    df = pd.read_csv(DATA).sort_values("timestamp").reset_index(drop=True)
    X, y = to_matrix(df), df["label"]
    train = df["day"] <= TRAIN_LAST_DAY
    fit, valid, test = df["day"] < VALID_FIRST_DAY, train & (df["day"] >= VALID_FIRST_DAY), ~train
    print(f"{len(df):,} events | train {train.sum():,} (days 1-70) | test {test.sum():,} (days 71-90) | "
          f"attacks {y.mean():.1%}")

    print("Tuning XGBoost with time-ordered 3-fold CV on days 1-70 ...")
    best, grid_table = tune(X[train], y[train])
    grid_table.to_csv(RESULTS / "risk_cv_grid.csv", index=False)
    print(f"Best: {best}")

    pos_weight = lambda mask: float((y[mask] == 0).sum() / max((y[mask] == 1).sum(), 1))  # noqa: E731
    makers = {
        "XGBoost": lambda mask: xgb_model(best, pos_weight(mask)),
        "Logistic Regression": lambda mask: make_pipeline(
            StandardScaler(), LogisticRegression(class_weight="balanced", max_iter=3000)),
        "Random Forest": lambda mask: RandomForestClassifier(
            n_estimators=300, min_samples_leaf=2, class_weight="balanced_subsample", n_jobs=-1, random_state=SEED),
    }

    # 1) Trained on days 1-60, each model picks its threshold on the validation days 61-70
    # 2) Refit on days 1-70 and evaluated once on the test days 71-90
    scores, f1_thresholds = {}, {}
    for name, make in makers.items():
        print(f"Training {name}")
        val_score = make(fit).fit(X[fit], y[fit]).predict_proba(X[valid])[:, 1]
        f1_thresholds[name] = best_f1_threshold(y[valid], val_score)
        if name == "XGBoost":
            thresholds = tune_thresholds(y[valid], val_score)
            print(f"  allow / step-up / deny cut-offs from validation: {thresholds}")
        final = make(train).fit(X[train], y[train])
        scores[name] = final.predict_proba(X[test])[:, 1]
        if name == "XGBoost":
            model = final

    y_test = y[test].to_numpy()
    comparison = pd.DataFrame({name: {"threshold": f1_thresholds[name], **metrics(y_test, s, f1_thresholds[name])}
                               for name, s in scores.items()}).T
    comparison.index.name = "model"
    comparison.to_csv(RESULTS / "risk_model_comparison.csv", float_format="%.4f")

    # Three-way decisions on the test days
    xgb_score = scores["XGBoost"]
    decided = decisions(xgb_score, thresholds)
    test_df = df[test].assign(score=xgb_score, decision=decided)
    by_label = pd.crosstab(test_df["label"].map({0: "normal", 1: "attack"}), test_df["decision"], normalize="index") * 100
    by_scenario = pd.crosstab(test_df["scenario"], test_df["decision"], normalize="index") * 100
    for col in ("allow", "step_up", "deny"):
        by_label[col] = by_label.get(col, 0.0)
        by_scenario[col] = by_scenario.get(col, 0.0)
    by_label[["allow", "step_up", "deny"]].to_csv(RESULTS / "risk_decisions.csv", float_format="%.2f")
    by_scenario[["allow", "step_up", "deny"]].to_csv(RESULTS / "risk_decisions_by_scenario.csv", float_format="%.2f")
    flagged = metrics(y_test, xgb_score, thresholds["allow_below"])  # "not allowed outright"
    at_half = {name: metrics(y_test, sc) for name, sc in scores.items()}
    pd.DataFrame(at_half).T.to_csv(RESULTS / "risk_model_comparison_at_0.5.csv", float_format="%.4f")

    # SHAP
    booster = model.get_booster()
    booster.feature_names = FEATURE_COLUMNS
    contribs = explain(booster, X[test])[:, :-1]
    shap_imp = pd.Series(np.abs(contribs).mean(axis=0), index=FEATURE_COLUMNS).sort_values(ascending=False)
    shap_imp.rename("mean_abs_shap").to_csv(RESULTS / "risk_shap_importance.csv", float_format="%.4f")

    lat = latency(booster, X[test].iloc[[0]])
    charts(y_test, scores, confusion_matrix(y_test, (xgb_score >= f1_thresholds["XGBoost"]).astype(int)), shap_imp, by_scenario)

    booster.save_model(MODELS / "risk.json")
    version = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M")
    meta = {
        "model": f"xgboost-{version}",
        "features": FEATURE_COLUMNS,
        "thresholds": thresholds,
        "params": {**best, "scale_pos_weight": round(pos_weight(train), 2)},
        "trained_at": datetime.now(timezone.utc).isoformat(),
        "data": {"file": "ml/data/access_events.csv", "events": len(df), "attack_share": round(float(y.mean()), 4),
                 "train_days": "1-70", "test_days": "71-90"},
        "test_metrics": {k: round(float(v), 4) for k, v in comparison.loc["XGBoost"].items()},
        "test_metrics_flagged": {k: round(float(v), 4) for k, v in flagged.items()},
        "latency_ms": {k: round(v, 3) for k, v in lat.items()},
    }
    (MODELS / "risk_meta.json").write_text(json.dumps(meta, indent=2))

    pd.set_option("display.width", 140)
    print("\nTest days 71-90 (each model at the threshold it chose on the validation days):")
    print(comparison[["threshold", "precision", "recall", "f1", "roc_auc", "pr_auc", "tp", "fp", "fn"]].round(4).to_string())
    print(f"\nXGBoost 'flagged' (score >= {thresholds['allow_below']}): precision {flagged['precision']:.4f}, "
          f"recall {flagged['recall']:.4f}, F1 {flagged['f1']:.4f}")
    print("\nDecisions on test days (% of events):")
    print(by_label[["allow", "step_up", "deny"]].round(2).to_string())
    print("\nBy scenario:")
    print(by_scenario[["allow", "step_up", "deny"]].round(1).to_string())
    print("\nTop SHAP features:", ", ".join(shap_imp.head(6).index))
    print(f"Latency: score {lat['score_mean_ms']:.3f} ms mean, score+SHAP {lat['score_plus_shap_p95_ms']:.3f} ms p95")
    print(f"\nSaved {MODELS / 'risk.json'} and results in {RESULTS}")


if __name__ == "__main__":
    main()
