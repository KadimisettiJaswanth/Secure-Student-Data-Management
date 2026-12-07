from pydantic_settings import BaseSettings
from pydantic import Field


class Settings(BaseSettings):
    """Application settings loaded from environment variables and .env file."""

    # Database
    DATABASE_URL: str = "postgresql+asyncpg://records_user:records_dev@localhost:5432/student_records"
    DB_POOL_SIZE: int = 20
    DB_MAX_OVERFLOW: int = 20
    SQL_ECHO: bool = False  # log every SQL statement (slow; for debugging queries only)

    # Object storage: MinIO locally, or AWS S3.
    # For AWS S3 leave S3_ENDPOINT_URL empty, set S3_REGION, and use S3_SSE=AES256 (S3-managed
    # keys) or S3_SSE=aws:kms with S3_SSE_KMS_KEY_ID. Files are already AES-256-GCM encrypted by
    # the backend; server-side encryption is a second layer at rest.
    S3_ENDPOINT_URL: str | None = "http://localhost:9000"
    S3_REGION: str = "us-east-1"
    S3_ACCESS_KEY: str | None = "minioadmin"
    S3_SECRET_KEY: str | None = "minioadmin123"
    S3_BUCKET: str = "student-records"
    S3_SSE: str = ""  # "" (MinIO without KMS) | "AES256" | "aws:kms"
    S3_SSE_KMS_KEY_ID: str | None = None
    MAX_UPLOAD_MB: int = 10

    # Blockchain
    L1_RPC_URL: str = "http://localhost:8545"
    L1_CHAIN_ID: int = 31337
    L2_RPC_URL: str = "http://localhost:8546"
    L2_CHAIN_ID: int = 31338
    RELAYER_PRIVATE_KEY: str = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"

    # Auth
    JWT_SECRET_KEY: str = "change-me-in-production"
    JWT_ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 15
    REFRESH_TOKEN_EXPIRE_DAYS: int = 7
    MFA_TOKEN_EXPIRE_MINUTES: int = 5
    STEP_UP_TOKEN_EXPIRE_MINUTES: int = 5
    MAX_FAILED_LOGINS: int = 5
    LOCKOUT_MINUTES: int = 15

    # Encryption
    MASTER_KEY_HEX: str = "0000000000000000000000000000000000000000000000000000000000000000"

    # Risk model (ml/train.py). Empty path = ml/models/risk.json in this repo.
    RISK_MODEL_PATH: str | None = None
    # Decision cut-offs: below ALLOW -> allow, from DENY up -> deny, in between -> step-up.
    # Leave empty to use the cut-offs tuned on validation data (saved with the model).
    RISK_ALLOW_BELOW: float | None = None
    RISK_DENY_FROM: float | None = None

    # Merkle batching of low-sensitivity reads on Layer 2: anchor when this many are pending,
    # or when the oldest has waited this long. 0 = log every read individually.
    AUDIT_BATCH_SIZE: int = 20
    AUDIT_BATCH_MAX_WAIT_SECONDS: int = 300

    # Background job that re-hashes every stored object against Layer 2 (0 = off)
    INTEGRITY_JOB_MINUTES: int = 10

    # Salt for on-chain identity references: keccak256(userId + salt)
    CHAIN_SALT: str = "change-me-chain-salt"

    # Password given to every user created by scripts/seed.py (development only)
    SEED_PASSWORD: str = "ChangeMe@123"

    # App. DEBUG=false is production mode: the API refuses to start with development secrets.
    APP_NAME: str = "Student Records Portal"
    DEBUG: bool = True

    model_config = {
        "env_file": ".env",
        "env_file_encoding": "utf-8",
        "case_sensitive": True,
    }


# Development defaults that must never be used in production. The relayer key is Hardhat's
# first test account, whose private key is public.
_DEV_DEFAULTS = {
    "JWT_SECRET_KEY": "change-me-in-production",
    "CHAIN_SALT": "change-me-chain-salt",
    "RELAYER_PRIVATE_KEY": "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80",
    "S3_SECRET_KEY": "minioadmin123",
    "SEED_PASSWORD": "ChangeMe@123",
}


def unsafe_settings(s: Settings) -> list[str]:
    """Settings that are still development placeholders or too weak for production."""
    problems = [f"{name} is the development default" for name, value in _DEV_DEFAULTS.items()
                if getattr(s, name) == value]
    if set(s.MASTER_KEY_HEX) == {"0"}:
        problems.append("MASTER_KEY_HEX is the all-zero placeholder")
    if len(s.JWT_SECRET_KEY) < 32:
        problems.append("JWT_SECRET_KEY is shorter than 32 characters")
    if len(s.CHAIN_SALT) < 16:
        problems.append("CHAIN_SALT is shorter than 16 characters")
    return problems


def check_production_settings(s: Settings) -> None:
    """Refuse to run in production mode (DEBUG=false) with development secrets."""
    problems = unsafe_settings(s)
    if not s.DEBUG and problems:
        raise RuntimeError(
            "Refusing to start with DEBUG=false: " + "; ".join(problems)
            + ". Set real values in backend/.env (see .env.example)."
        )


settings = Settings()
