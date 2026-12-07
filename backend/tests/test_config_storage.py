"""Production guard (DEBUG=false refuses development secrets), AWS S3 options, and how chain
reverts are recognised on both Hardhat and Ganache."""
import pytest
from web3.exceptions import ContractLogicError, Web3RPCError

from app.config import Settings, check_production_settings, unsafe_settings
from app.services import storage_service
from app.services.chain_service import _as_revert

STRONG = {
    "JWT_SECRET_KEY": "j" * 48, "CHAIN_SALT": "s" * 24, "MASTER_KEY_HEX": "ab" * 32,
    "RELAYER_PRIVATE_KEY": "0x" + "12" * 32, "S3_SECRET_KEY": "a-real-secret", "SEED_PASSWORD": "Unused@98765",
}


def _settings(**overrides) -> Settings:
    return Settings(_env_file=None, **overrides)


def test_development_defaults_are_flagged_but_allowed_in_debug():
    s = _settings(DEBUG=True)
    problems = unsafe_settings(s)
    assert any("JWT_SECRET_KEY" in p for p in problems)
    assert any("MASTER_KEY_HEX" in p for p in problems)
    assert any("RELAYER_PRIVATE_KEY" in p for p in problems)
    check_production_settings(s)  # no error in development


def test_production_refuses_development_secrets():
    with pytest.raises(RuntimeError, match="DEBUG=false"):
        check_production_settings(_settings(DEBUG=False))
    with pytest.raises(RuntimeError, match="shorter than 32"):
        check_production_settings(_settings(DEBUG=False, **(STRONG | {"JWT_SECRET_KEY": "short"})))


def test_production_starts_with_real_secrets():
    s = _settings(DEBUG=False, **STRONG)
    assert unsafe_settings(s) == []
    check_production_settings(s)


def test_s3_options_for_minio_and_aws(monkeypatch):
    monkeypatch.setattr(storage_service.settings, "S3_ENDPOINT_URL", "http://localhost:9000")
    assert storage_service.client_options()["endpoint_url"] == "http://localhost:9000"

    # AWS: no endpoint, standard credential chain when no keys are configured
    for name, value in {"S3_ENDPOINT_URL": "", "S3_ACCESS_KEY": None, "S3_SECRET_KEY": None,
                        "S3_REGION": "ap-south-1"}.items():
        monkeypatch.setattr(storage_service.settings, name, value)
    options = storage_service.client_options()
    assert storage_service.is_aws()
    assert "endpoint_url" not in options and "aws_access_key_id" not in options
    assert options["region_name"] == "ap-south-1"


@pytest.mark.parametrize("sse, expected", [
    ("", {}),
    ("AES256", {"ServerSideEncryption": "AES256"}),
    ("aws:kms", {"ServerSideEncryption": "aws:kms", "SSEKMSKeyId": "alias/records"}),
])
def test_server_side_encryption_options(monkeypatch, sse, expected):
    monkeypatch.setattr(storage_service.settings, "S3_SSE", sse)
    monkeypatch.setattr(storage_service.settings, "S3_SSE_KMS_KEY_ID", "alias/records")
    assert storage_service.put_options() == expected


def test_bad_sse_value_is_rejected(monkeypatch):
    monkeypatch.setattr(storage_service.settings, "S3_SSE", "aes")
    with pytest.raises(ValueError):
        storage_service.put_options()


def test_reverts_are_recognised_from_hardhat_and_ganache():
    hardhat = ContractLogicError("execution reverted: Commitment not found")
    assert _as_revert(hardhat) is hardhat
    ganache = Web3RPCError("rpc error", rpc_response={"error": {
        "message": "VM Exception while processing transaction: revert Commitment not found", "code": -32000}})
    assert _as_revert(ganache).args[0] == "Commitment not found"
    # A real outage is not a revert
    assert _as_revert(Web3RPCError("rpc error", rpc_response={"error": {"message": "header not found"}})) is None
    assert _as_revert(ConnectionError("refused")) is None
