# Architecture

## System Overview

This project is a Blockchain-Integrated Smart Education Record Management System implementing Zero Trust Architecture with AI-powered adaptive access control.

## Components

### Frontend (React + Vite + Tailwind)
- Single-page application
- Role-based dashboards
- Real-time security monitoring

### Backend (FastAPI)
- RESTful API with JWT + MFA authentication
- Policy engine implementing Zero Trust principles
- Envelope encryption for record storage
- Blockchain relay service

### Layer 1 - Access Policy Chain (port 8545; Ganache with saved state, or Hardhat in memory)
- Smart contract: `AccessPolicy.sol`
- Manages RBAC + ABAC permissions
- Stores identity hashes and access grants
- No personal data on-chain
- Storage holds only what `checkAccess` needs: a grant is one packed slot (expiry, actions,
  flags); who and which record are in the indexed `AccessGranted` event. Grants are listed from
  events, never by looping over arrays (77,635 gas per grant vs. 82,933 in the base paper)

### Layer 2 - Audit Ledger Chain (port 8546)
- Smart contract: `AuditLedger.sol`
- Immutable audit trail
- Hash commitments for record integrity (append-only; the backend caches ones it has read)
- Each individually logged access stores one hash slot; the entry itself is in the
  `AccessLogged` event and `verifyAccessLog` checks it against the hash (51,705 gas per entry)
- Batch anchoring with Merkle proofs for routine low-sensitivity reads (`verifyBatchEntry`)

### PostgreSQL
- User accounts and metadata
- Record metadata and encrypted keys
- Access request logs
- Login events for ML training

### MinIO (S3-compatible)
- Encrypted record storage
- Private bucket: `student-records`
- No plaintext data at rest

### AI Risk Engine (XGBoost)
- Real-time risk scoring (0-1)
- SHAP explanations
- Trained on synthetic access patterns

## Access Request Flow

1. User authenticates (password + TOTP)
2. User requests a record
3. Backend verifies JWT + MFA level
4. Layer 1 checks permissions (RBAC + ABAC)
5. XGBoost scores request risk
6. Policy engine decides: allow / step-up / deny
7. If allowed: fetch ciphertext from S3
8. Verify SHA-256 against Layer 2 commitment
9. Decrypt with AES-256-GCM
10. Log access to Layer 2
11. Return record to user
