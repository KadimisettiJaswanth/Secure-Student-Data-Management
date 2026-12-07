# Risk engine (Part 8)

XGBoost model that scores every record request from 0 (normal) to 1 (risky), with SHAP reasons.
The backend loads `models/risk.json` once at start-up (`backend/app/services/risk_service.py`).

## Run

```bash
cd backend
.venv\Scripts\activate
python ../ml/generate_data.py   # -> ml/data/access_events.csv
python ../ml/train.py           # -> ml/models/risk.json, risk_meta.json, docs/results/*
```

Restart the backend afterwards; `GET /health` shows `risk_model: ok (xgboost-...)`.
Without a trained model the backend falls back to fixed rules (`rules-v1`).

## Data (synthetic, stated openly)

No public dataset of student-record access exists, so `generate_data.py` simulates one:

- 200 users over 90 days: 100 students, 60 faculty, 20 advisors, 10 exam cell, 10 admins, 3 departments.
- Normal behaviour per role: staff work Mon–Sat around 09:00–17:00 (sometimes evenings), students
  log in on ~30% of days, often in the evening. Daily reads: faculty 5–20, advisors 3–10,
  exam cell 10–30 (60–150 in two exam weeks), admins 2–10, students 1–3.
- Benign noise on purpose: new laptops, travel networks, sign-in typos, late work, exam-week bulk work.
- About 7% attacks, labelled 1: credential stuffing, off-hours access, impossible travel,
  insider bulk export, privilege misuse, new device + high-sensitivity record.
- Features are computed from each user's history with **the same definitions** as the backend's
  `context_service`, so the model sees in training exactly what it sees in production.

Limitations to state in the report: behaviour profiles are assumptions, attacks follow known
patterns, and "location" is the network (IP), not GPS. A sanity check on a public login-anomaly
dataset (e.g. the RBA dataset on Kaggle) is a suggested addition.

## Features (`features.py`)

| Feature | Meaning |
|---|---|
| new_device | device first seen < 24 h ago and the user has an older device |
| hour_of_day, off_hours | campus time; off-hours = before 08:00, from 19:00, or Sunday |
| location_changed | IP differs from the last two sign-ins |
| failed_attempts_24h | failed sign-ins on the account in 24 h |
| requests_last_1h, request_ratio | reads in the last hour, and that vs. the user's 7-day hourly average |
| record_sensitivity | 0 low, 1 medium, 2 high |
| role_record_type_match | does this role normally read this record type |
| distinct_students_1h | different students' records read in 1 h |
| previous_denials_24h | denied requests in 24 h |
| days_since_last_login | gap before the current session |
| role_* | one-hot role |

## Method

- Split by time: days 1–70 train, 71–90 test (a random split would leak the future).
- XGBoost with `scale_pos_weight`; hyperparameters tuned by time-ordered 3-fold CV on PR-AUC.
- Decision cut-offs tuned on days 61–70: *allow below* keeps ≥ 98% of attacks out of "allow";
  *deny from* is where ≥ 98% of denials are real attacks. In between → step-up (fresh TOTP).
- Baselines on the same split: Logistic Regression and Random Forest.
- Explanations: exact TreeSHAP values from XGBoost (`pred_contribs`), shown as readable reasons.

Results (tables and charts) are written to `docs/results/` by `train.py`.
