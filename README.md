# Student Records Portal

**Blockchain-Integrated Smart Education Record Management System**

A Zero Trust architecture for managing sensitive student records with dual-blockchain verification, AI-powered adaptive access control, and end-to-end encryption.

## Architecture

```
┌─────────────┐     ┌──────────────────────────────────────────┐
│   Frontend   │────▶│              FastAPI Backend              │
│  React+Vite  │◀────│                                          │
└─────────────┘     │  ┌────────┐ ┌────────┐ ┌──────────────┐ │
                    │  │  Auth  │ │ Crypto │ │ Policy Engine│ │
                    │  └────┬───┘ └───┬────┘ └──────┬───────┘ │
                    │       │         │              │         │
                    │  ┌────▼───┐ ┌───▼────┐ ┌──────▼───────┐ │
                    │  │PostgreSQL│ │ MinIO │ │  XGBoost AI  │ │
                    │  └────────┘ └────────┘ └──────────────┘ │
                    │       │                        │         │
                    │  ┌────▼────────────────────────▼───────┐ │
                    │  │        Blockchain Service            │ │
                    │  └──┬──────────────────────────────┬───┘ │
                    └─────┼──────────────────────────────┼─────┘
                     ┌────▼─────┐              ┌────────▼────┐
                     │ Layer 1  │              │   Layer 2   │
                     │ Access   │              │   Audit     │
                     │ Policy   │              │   Ledger    │
                     │ :8545    │              │   :8546     │
                     └──────────┘              └─────────────┘
```

## Quick Start

**Already set up?**
1. Start Docker: `docker compose up -d`
2. Double-click `start-chains.bat`. It starts both chains (Ganache, saving their state in
   `chain-data\`), deploys the contracts only if they aren't there yet, and syncs identities,
   owner grants and record hashes from the database. Grants and audit entries survive restarts.
   `start-chains.bat fresh` uses in-memory Hardhat nodes that start empty instead; delete
   `chain-data\` to reset the persistent chains.
3. Double-click `start-dev.bat`. It opens the backend and the frontend. Open http://localhost:5173.

To start only the backend, run `backend\start.bat` (it always uses the project's virtual environment).
Without the chains running, logging in works but opening or uploading records is refused (fail closed).

### How a record request is handled (Part 7)
`GET /records/{id}` runs the Zero Trust pipeline on every request:
Layer 1 `checkAccess` → risk score (allow / step-up / deny) → SHA-256 vs the Layer 2 commitment →
AES-256-GCM decrypt → Layer 2 audit entry. Step-up returns `401 step_up_required`; the frontend asks
for a TOTP code (`POST /auth/step-up`) and repeats the request with `X-Step-Up-Token`.

### Screens by role (Part 9)
- **Students, My data**: "who accessed my data" timeline (with purpose, decision, and a Verify
  button that checks the entry on Layer 2), access requests to approve or decline, and sharing:
  time-limited read grants on Layer 1 that can be revoked at once.
- **Faculty, advisors, exam cell, Requests**: ask a student for records outside their role,
  stating a purpose (`POST /share-requests`). Approved records appear on the Records page.
- **Everyone, Policies**: the live role policies read from the Layer 1 contract. Admins can change
  a role's actions after a fresh 2-step code; each change raises a `policy_change` alert.
- **Admins, Security centre**: decisions per day and per role, risk score distribution, top risk
  reasons, latency and Layer 2 batching (`GET /security/stats`), plus alerts and the integrity check.
- **Admins, Audit**: every access with its Layer 2 entry and Merkle proof checking.

### Prerequisites
- Python 3.11+
- Node.js 20+
- Docker Desktop
- Git

### 1. Clone and Setup
```bash
git clone <repo-url>
cd <project-folder>
cp .env.example .env
```

### 2. Start Infrastructure
```bash
# Start PostgreSQL and MinIO (the backend creates the private "student-records" bucket on first use)
docker compose up -d

# Start Layer 1 and Layer 2 (two terminals). Persistent (Ganache, data in chain-data/):
cd contracts && npm run chain:l1
cd contracts && npm run chain:l2
# ...or in-memory Hardhat nodes that forget everything when stopped:
cd contracts && npm run node:l1
cd contracts && npm run node:l2
```

### 3. Deploy Smart Contracts
```bash
cd contracts
npm run deploy-if-needed:l1   # keeps an existing deployment on a persistent chain
npm run deploy-if-needed:l2   # (npm run deploy:l1 / deploy:l2 always deploy a new copy)
npm run gas-table             # gas per contract operation
```

### 4. Start Backend
```bash
cd backend
python -m venv .venv
.venv\Scripts\activate    # Windows
pip install -r requirements.txt
alembic upgrade head
python -m scripts.seed      # demo users, password: ChangeMe@123
uvicorn app.main:app --reload --port 8000
```

### Run the tests
```bash
cd backend
pip install -r requirements-dev.txt
pytest                      # needs Postgres running; test data is rolled back

cd contracts
npx hardhat test
```
GitHub Actions (`.github/workflows/ci.yml`) runs the contract tests, the backend tests against
Postgres + MinIO, and the frontend build on every push.

### Evaluation (Part 10)
With Docker, both chains and the trained model in place:
```bash
cd backend
python -m evaluation              # all metrics, about 10 minutes
python -m evaluation gas auth     # only some parts
```
It measures every metric in the abstract (authorization accuracy over 342 cases, risk
classification, latency with Locust at 10/50/100 users, tampering detection, audit
completeness, authentication attacks, gas vs. the base paper) and writes CSVs, charts and
`docs/results/evaluation_summary.md`. It creates its own temporary users and removes them after.

### Production mode and AWS S3
- `DEBUG=false` is production mode: the API refuses to start while any development secret is
  still set (`JWT_SECRET_KEY`, `CHAIN_SALT`, `MASTER_KEY_HEX`, `RELAYER_PRIVATE_KEY`,
  `S3_SECRET_KEY`, `SEED_PASSWORD`). Generate secrets with
  `python -c "import secrets; print(secrets.token_hex(32))"`.
- AWS S3 instead of MinIO: leave `S3_ENDPOINT_URL` empty, set `S3_REGION` and `S3_SSE=AES256`
  (or `aws:kms` with `S3_SSE_KMS_KEY_ID`). Without access keys the standard AWS credential chain
  (environment, profile, IAM role) is used. A bucket the backend creates has all public access
  blocked. Files are already AES-256-GCM encrypted before upload; SSE is a second layer.

### 5. Start Frontend
```bash
cd frontend
npm install
npm run dev
```

### 6. Access the Application
- **Frontend**: http://localhost:5173
- **API Docs**: http://localhost:8000/docs
- **MinIO Console**: http://localhost:9001 (minioadmin / minioadmin123)

## Project Structure

```
project/
├── contracts/          # Hardhat: AccessPolicy.sol (L1), AuditLedger.sol (L2)
├── backend/            # FastAPI: auth, crypto, storage, chain, risk, policy
├── ml/                 # XGBoost risk engine: data generator, training, model
├── frontend/           # React + Vite + Tailwind dashboard
├── docs/               # Architecture diagrams, report chapters
├── docker-compose.yml  # PostgreSQL + MinIO
├── .env.example        # Environment variables template
└── README.md
```

## Security Features

- **Zero Trust**: Every request verified independently
- **Dual Blockchain**: Separate chains for access policy and audit trail
- **Envelope Encryption**: AES-256-GCM with wrapped DEKs
- **MFA**: Password + TOTP with step-up authentication
- **AI Risk Scoring**: XGBoost with SHAP explanations
- **Crypto-Shredding**: GDPR-compliant data erasure

## Team Roles

| Role | Owns Parts | Supports |
|------|-----------|----------|
| Blockchain Lead | 5, 6 | 7 |
| Backend & Security Lead | 2, 3, 4, 7 | 10 |
| AI/ML Lead | 8 | 10 |
| Frontend & Testing Lead | 9, 10 | 1 |

## Tech Stack

| Layer | Technology |
|-------|-----------|
| Frontend | React (Vite) + Tailwind CSS |
| Backend | FastAPI + SQLAlchemy + Alembic |
| Database | PostgreSQL 16 |
| Object Store | MinIO / AWS S3 |
| Blockchain | Solidity + Hardhat + OpenZeppelin |
| Chain Client | web3.py |
| AI/ML | XGBoost + scikit-learn + SHAP |
| Infrastructure | Docker Compose |

## License

This project is for academic purposes.
