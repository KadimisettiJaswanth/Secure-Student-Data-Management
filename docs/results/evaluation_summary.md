# Evaluation results

Generated 2026-11-05 08:01 by `python -m evaluation` (backend). Every number below comes from the CSV files next to this one.

| Metric (from the abstract) | Target | Measured | Met |
|---|---|---|---|
| Authorization accuracy | 100% match | 342/342 cases (100.0%) | ✅ |
| Risk-classification performance | F1 ≥ 0.90 (synthetic data) | F1 0.910, precision 0.974, recall 0.854, ROC-AUC 0.986 | ✅ |
| Access latency | p95 < 500 ms at 10/50/100 users | worst p95 of allowed reads 4,400 ms | ❌ |
| Integrity verification success | 100% detected | job 100% (70 tampered), on read 100%, false positives 0 | ✅ |
| Audit completeness | 100% | 3114/3121 entries verified on Layer 2 | ❌ |
| Authentication security | all blocked | 13/13 attacks blocked | ✅ |
| Blockchain transaction cost | lower than the base paper | grant 77,635 vs 82,933; read 51,705 vs 431,747 | ✅ |

## Authorization accuracy

342 cases: every role × record type × own/other department × advisee × grant state (none, active, revoked, expired) for reads, plus every role × record type × student for uploads, run through the real pipeline on the real chains. Expected outcomes are written independently of the implementation (`evaluation/authorization.py`).

| Expected → decided | Cases |
|---|---|
| permit → permit | 153 |
| permit → deny | 0 |
| deny → permit | 0 |
| deny → deny | 189 |

Correct by grant state: none 72/72, active 66/66, revoked 66/66, expired 66/66, n/a 72/72

Reads that Layer 1 permitted, as finally decided by the risk engine: allow 117, step_up 0, deny 21. (Each subject opens up to 36 records within minutes, which the model rightly treats as bulk access.)

## Risk classification (held-out test set, days 71–90)

| Model | Precision | Recall | F1 | ROC-AUC | PR-AUC |
|---|---|---|---|---|---|
| XGBoost | 0.974 | 0.854 | 0.910 | 0.986 | 0.951 |
| Logistic Regression | 0.860 | 0.803 | 0.830 | 0.977 | 0.905 |
| Random Forest | 0.950 | 0.881 | 0.914 | 0.989 | 0.952 |

Decisions with the tuned cut-offs: attacks 83.9% denied, 9.9% stepped up, 6.2% allowed; normal requests 97.9% allowed, 1.9% stepped up, 0.14% denied. Trained on synthetic data (`ml/generate_data.py`).

## Access latency (Locust)

Each level ran 45s with its own students opening their records (1–3 s between requests), against a separate API process with the real chains, database, object storage and XGBoost + SHAP. Client-side times, by outcome:

| Users | Outcome | Requests | p50 ms | p95 ms | p99 ms | Req/s |
|---|---|---|---|---|---|---|
| 10 | allow, Merkle batch | 94 | 66 | 250 | 1,200 | 2.1 |
| 10 | allow, individual L2 tx | 102 | 100 | 1,100 | 10,000 | 2.3 |
| 50 | allow, Merkle batch | 439 | 94 | 1,900 | 2,900 | 9.9 |
| 50 | allow, individual L2 tx | 467 | 170 | 3,200 | 11,000 | 10.5 |
| 100 | allow, Merkle batch | 615 | 610 | 2,100 | 3,600 | 13.9 |
| 100 | allow, individual L2 tx | 580 | 2,500 | 4,400 | 12,000 | 13.1 |
| 100 | error 409 | 7 | 3,100 | 6,200 | 6,200 | 0.2 |

Time inside the pipeline (server side, allowed reads):

| Users | Reads | Count | p50 ms | p95 ms |
|---|---|---|---|---|
| 10 | individual L2 tx | 103 | 77.5 | 567.2 |
| 10 | Merkle batch | 94 | 38.1 | 73.6 |
| 50 | individual L2 tx | 473 | 126.2 | 1,875.9 |
| 50 | Merkle batch | 447 | 52.9 | 773.2 |
| 100 | individual L2 tx | 591 | 2,165.4 | 2,635.0 |
| 100 | Merkle batch | 632 | 288.4 | 776.2 |

Errors: 7. Allowed share of all requests: 99.7%.

## Integrity verification

| Tampering | Cases | Caught by the 10-minute job | Blocked when opened |
|---|---|---|---|
| One byte of the stored ciphertext flipped | 50 | 50 | 50 |
| Hash in the database replaced | 20 | 20 | 20 |
| Untouched (control) | 10 | 0 false alarms | 10 served normally |

## Audit completeness

Every request made during this evaluation (3121), after the load test, checked on Layer 2: individually logged reads against the hash stored by `logAccess` (`verifyAccessLog`), batched reads by their Merkle proof (`verifyBatchEntry`), uploads by their transaction receipt.

| Entry type | Count |
|---|---|
| read/batched/verified | 1219 |
| read/individual/FAILED | 7 |
| read/individual/verified | 1471 |
| write/individual/verified | 424 |

Limitation: an upload that Layer 1 refuses is rejected before a record exists, so it is not written to the access log or Layer 2.

## Authentication security

| Attack | Blocked | Result |
|---|---|---|
| Password brute force (account lockout) | yes | 5 wrong passwords -> 401; correct password afterwards -> 423 (Too many failed attempts. Try again in 15 minute(s).) |
| Login flooding from one IP (rate limit) | yes | 15 attempts in a row: first 429 at attempt 11 |
| Login without MFA (using the password-step token) | yes | /auth/me, /records, /students -> [401, 401, 401] |
| Wrong 2-step code | yes | -> 401 |
| Tampered JWT (role changed to admin, old signature) | yes | GET /users -> 401 |
| JWT signed with a different key | yes | GET /users -> 401 |
| Unsigned JWT (alg: none) | yes | GET /users -> 401 |
| Replay of an expired access token | yes | GET /users -> 401 |
| Privilege escalation (student calling an admin API) | yes | /auth/me -> 200; GET /users -> 403 |
| Replay of a used refresh token | yes | replayed old token -> 401; newest token after the replay -> 401 (whole session revoked) |
| Refresh token used after sign-out | yes | -> 401 |
| Sensitive action without step-up / with someone else's / a normal token as step-up | yes | none -> 401, other admin's -> 401, ordinary token -> 401; own fresh step-up -> 200 |
| Token of an account disabled after sign-in | yes | -> 403 |

## Blockchain transaction cost

Storage packing (small fields share one 32-byte slot) and storing only what the contract needs to decide, with the rest in indexed events, cut the cost of every write:

| Operation | Before | After | Saving |
|---|---|---|---|
| registerIdentity | 93,327 | 71,175 | 23.7% |
| setRolePolicy | 51,119 | 51,119 | 0.0% |
| grantAccess | 166,044 | 77,635 | 53.2% |
| revokeAccess | 30,540 | 30,406 | 0.4% |
| checkAccess | 39,312 | 37,231 | 5.3% |
| commitRecord | 93,891 | 71,862 | 23.5% |
| logAccess | 140,792 | 51,705 | 63.3% |
| anchorBatch | 70,783 | 70,761 | 0.0% |

Against the base paper:

| Operation | Base paper | This project | Note |
|---|---|---|---|
| Grant access | 82,933 | 77,635 | grantAccess on Layer 1 |
| List a user's grants | 621,025 | 0 | read from AccessGranted events; no transaction |
| Authorized read (cross-chain in the paper) | 431,747 | 51,705 | checkAccess is a free view call + logAccess on Layer 2 |
| Authorized read, low sensitivity (Merkle batch of 20) | 431,747 | 2,683 | anchorBatch shared by 20 reads |
| Authorized read, low sensitivity (Merkle batch of 200) | 431,747 | 268 | measured by scripts/gas_batching.py |

Charts: `eval_gas.png`, `gas_batching.png`.
