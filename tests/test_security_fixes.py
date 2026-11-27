from types import SimpleNamespace

import pytest
from starlette.requests import Request

from app.core.limiter import get_client_ip
from app.core.security import create_refresh_token, decode_token
from app.services import auth_service
from app.services.app_attest import AttestationError
from app.services.attest_service import AttestService


def test_create_refresh_token_unique_jti():
    t1 = create_refresh_token("u1")
    t2 = create_refresh_token("u1")
    assert t1 != t2

    p1 = decode_token(t1)
    p2 = decode_token(t2)
    assert "jti" in p1 and p1["jti"]
    assert "jti" in p2 and p2["jti"]
    assert p1["jti"] != p2["jti"]


def _make_request(headers: dict[str, str], client_host: str = "10.0.0.5") -> Request:
    raw_headers = [(k.lower().encode("latin-1"), v.encode("latin-1")) for k, v in headers.items()]
    scope = {
        "type": "http",
        "method": "POST",
        "path": "/api/v1/auth/login",
        "headers": raw_headers,
        "client": (client_host, 12345),
    }
    return Request(scope)


def test_get_client_ip_with_and_without_cf_header():
    req_with_cf = _make_request({"cf-connecting-ip": "203.0.113.42"}, client_host="10.0.0.5")
    assert get_client_ip(req_with_cf) == "203.0.113.42"

    req_without_cf = _make_request({}, client_host="10.0.0.5")
    assert get_client_ip(req_without_cf) == "10.0.0.5"


@pytest.mark.asyncio
async def test_verify_human_or_device_with_attestation(monkeypatch):
    called = {"attest": False, "turnstile": False}

    async def fake_verify_request(key_id, assertion, challenge, purpose, email):
        called["attest"] = True
        assert key_id == "k1"
        assert assertion == "a1"
        assert challenge == "c1"
        assert purpose == "login"
        assert email == "user@example.com"

    async def fake_turnstile(token, ip_address=None):
        called["turnstile"] = True

    monkeypatch.setattr(AttestService, "verify_request", fake_verify_request)
    monkeypatch.setattr(auth_service, "verify_turnstile_token", fake_turnstile)

    data = SimpleNamespace(
        email="user@example.com",
        turnstile_token=None,
        attest_key_id="k1",
        attest_assertion="a1",
        attest_challenge="c1",
    )
    await auth_service.verify_human_or_device(data, "login", "1.2.3.4")
    assert called["attest"] is True
    assert called["turnstile"] is False


@pytest.mark.asyncio
async def test_verify_human_or_device_without_attestation_uses_turnstile(monkeypatch):
    called = {"attest": False, "turnstile": False}

    async def fake_verify_request(*args, **kwargs):
        called["attest"] = True

    async def fake_turnstile(token, ip_address=None):
        called["turnstile"] = True
        assert token == "ts-token"
        assert ip_address == "1.2.3.4"

    monkeypatch.setattr(AttestService, "verify_request", fake_verify_request)
    monkeypatch.setattr(auth_service, "verify_turnstile_token", fake_turnstile)

    data = SimpleNamespace(
        email="user@example.com",
        turnstile_token="ts-token",
        attest_key_id=None,
        attest_assertion=None,
        attest_challenge=None,
    )
    await auth_service.verify_human_or_device(data, "register", "1.2.3.4")
    assert called["attest"] is False
    assert called["turnstile"] is True


@pytest.mark.asyncio
async def test_verify_human_or_device_partial_attestation_raises():
    data = SimpleNamespace(
        email="user@example.com",
        turnstile_token=None,
        attest_key_id="k1",
        attest_assertion=None,
        attest_challenge=None,
    )
    with pytest.raises(AttestationError) as exc:
        await auth_service.verify_human_or_device(data, "login", "1.2.3.4")
    assert exc.value.code == "ATTEST_INVALID"
