import base64
import hashlib

import pytest
from cryptography.hazmat.primitives.asymmetric import ec

from app.services.app_attest import AttestationError, verify_assertion, verify_attestation
from tests.attest_fixtures import build_assertion_b64, build_attestation_bundle


def test_verify_attestation_development_valid():
    bundle = build_attestation_bundle(environment="development")
    verified = verify_attestation(
        key_id_b64=bundle.key_id_b64,
        attestation_b64=bundle.attestation_b64,
        challenge="test-challenge-123",
        allowed_app_ids=[bundle.app_id],
        allow_development=True,
        root_cert_pem=bundle.root_cert_pem,
        now=bundle.now,
    )
    assert verified.key_id == bundle.key_id_b64
    assert verified.app_id == bundle.app_id
    assert verified.environment == "development"
    assert verified.public_key_pem == bundle.cred_public_key_pem
    assert verified.receipt_b64 == base64.b64encode(b"fake-apple-receipt").decode("ascii")


def test_verify_attestation_production_valid():
    bundle = build_attestation_bundle(environment="production")
    verified = verify_attestation(
        key_id_b64=bundle.key_id_b64,
        attestation_b64=bundle.attestation_b64,
        challenge="test-challenge-123",
        allowed_app_ids=[bundle.app_id],
        allow_development=False,
        root_cert_pem=bundle.root_cert_pem,
        now=bundle.now,
    )
    assert verified.environment == "production"


def test_verify_attestation_development_rejected_when_disallowed():
    bundle = build_attestation_bundle(environment="development")
    with pytest.raises(AttestationError) as exc:
        verify_attestation(
            key_id_b64=bundle.key_id_b64,
            attestation_b64=bundle.attestation_b64,
            challenge="test-challenge-123",
            allowed_app_ids=[bundle.app_id],
            allow_development=False,
            root_cert_pem=bundle.root_cert_pem,
            now=bundle.now,
        )
    assert exc.value.code == "ATTEST_INVALID"


def test_verify_attestation_wrong_challenge_nonce():
    bundle = build_attestation_bundle(challenge="challenge-a")
    with pytest.raises(AttestationError) as exc:
        verify_attestation(
            key_id_b64=bundle.key_id_b64,
            attestation_b64=bundle.attestation_b64,
            challenge="challenge-b",
            allowed_app_ids=[bundle.app_id],
            allow_development=True,
            root_cert_pem=bundle.root_cert_pem,
            now=bundle.now,
        )
    assert exc.value.code == "ATTEST_INVALID"


def test_verify_attestation_wrong_app_id():
    bundle = build_attestation_bundle(app_id="QL2URMB8X4.com.ayeapps.other")
    with pytest.raises(AttestationError) as exc:
        verify_attestation(
            key_id_b64=bundle.key_id_b64,
            attestation_b64=bundle.attestation_b64,
            challenge="test-challenge-123",
            allowed_app_ids=["QL2URMB8X4.com.ayeapps.ayekitchen"],
            allow_development=True,
            root_cert_pem=bundle.root_cert_pem,
            now=bundle.now,
        )
    assert exc.value.code == "ATTEST_INVALID"


def test_verify_attestation_nonzero_counter():
    bundle = build_attestation_bundle(counter=1)
    with pytest.raises(AttestationError) as exc:
        verify_attestation(
            key_id_b64=bundle.key_id_b64,
            attestation_b64=bundle.attestation_b64,
            challenge="test-challenge-123",
            allowed_app_ids=[bundle.app_id],
            allow_development=True,
            root_cert_pem=bundle.root_cert_pem,
            now=bundle.now,
        )
    assert exc.value.code == "ATTEST_INVALID"


def test_verify_attestation_mismatched_key_id():
    wrong_key_id = base64.b64encode(hashlib.sha256(b"other-key").digest()).decode("ascii")
    bundle = build_attestation_bundle(override_key_id_b64=wrong_key_id)
    with pytest.raises(AttestationError) as exc:
        verify_attestation(
            key_id_b64=bundle.key_id_b64,
            attestation_b64=bundle.attestation_b64,
            challenge="test-challenge-123",
            allowed_app_ids=[bundle.app_id],
            allow_development=True,
            root_cert_pem=bundle.root_cert_pem,
            now=bundle.now,
        )
    assert exc.value.code == "ATTEST_INVALID"


def test_verify_attestation_wrong_root():
    bundle = build_attestation_bundle(sign_with_other_root=True)
    with pytest.raises(AttestationError) as exc:
        verify_attestation(
            key_id_b64=bundle.key_id_b64,
            attestation_b64=bundle.attestation_b64,
            challenge="test-challenge-123",
            allowed_app_ids=[bundle.app_id],
            allow_development=True,
            root_cert_pem=bundle.root_cert_pem,
            now=bundle.now,
        )
    assert exc.value.code == "ATTEST_INVALID"


def test_verify_attestation_expired_cert():
    bundle = build_attestation_bundle(cred_expired=True)
    with pytest.raises(AttestationError) as exc:
        verify_attestation(
            key_id_b64=bundle.key_id_b64,
            attestation_b64=bundle.attestation_b64,
            challenge="test-challenge-123",
            allowed_app_ids=[bundle.app_id],
            allow_development=True,
            root_cert_pem=bundle.root_cert_pem,
            now=bundle.now,
        )
    assert exc.value.code == "ATTEST_INVALID"


def test_verify_attestation_wrong_fmt():
    bundle = build_attestation_bundle(fmt="packed")
    with pytest.raises(AttestationError) as exc:
        verify_attestation(
            key_id_b64=bundle.key_id_b64,
            attestation_b64=bundle.attestation_b64,
            challenge="test-challenge-123",
            allowed_app_ids=[bundle.app_id],
            allow_development=True,
            root_cert_pem=bundle.root_cert_pem,
            now=bundle.now,
        )
    assert exc.value.code == "ATTEST_INVALID"


@pytest.mark.parametrize(
    "bad_attestation",
    [
        "not-valid-base64!!!",
        base64.b64encode(b"not-cbor-data").decode("ascii"),
    ],
)
def test_verify_attestation_invalid_base64_or_cbor(bad_attestation):
    bundle = build_attestation_bundle()
    with pytest.raises(AttestationError) as exc:
        verify_attestation(
            key_id_b64=bundle.key_id_b64,
            attestation_b64=bad_attestation,
            challenge="test-challenge-123",
            allowed_app_ids=[bundle.app_id],
            allow_development=True,
            root_cert_pem=bundle.root_cert_pem,
            now=bundle.now,
        )
    assert exc.value.code == "ATTEST_INVALID"


def test_verify_assertion_valid():
    bundle = build_attestation_bundle()
    client_data = b"chal-1:login:user@example.com"
    assertion_b64 = build_assertion_b64(
        private_key=bundle.cred_private_key,
        app_id=bundle.app_id,
        counter=1,
        client_data=client_data,
    )
    new_counter = verify_assertion(
        assertion_b64=assertion_b64,
        client_data=client_data,
        public_key_pem=bundle.cred_public_key_pem,
        app_id=bundle.app_id,
        previous_counter=0,
    )
    assert new_counter == 1


@pytest.mark.parametrize("counter", [0, 4, 5])
def test_verify_assertion_counter_not_incremented(counter):
    bundle = build_attestation_bundle()
    client_data = b"chal-1:login:user@example.com"
    assertion_b64 = build_assertion_b64(
        private_key=bundle.cred_private_key,
        app_id=bundle.app_id,
        counter=counter,
        client_data=client_data,
    )
    with pytest.raises(AttestationError) as exc:
        verify_assertion(
            assertion_b64=assertion_b64,
            client_data=client_data,
            public_key_pem=bundle.cred_public_key_pem,
            app_id=bundle.app_id,
            previous_counter=5,
        )
    assert exc.value.code == "ATTEST_ASSERTION_INVALID"


@pytest.mark.parametrize(
    "other_client_data",
    [
        b"chal-1:login:other@example.com",
        b"chal-1:register:user@example.com",
    ],
)
def test_verify_assertion_different_client_data(other_client_data):
    bundle = build_attestation_bundle()
    assertion_b64 = build_assertion_b64(
        private_key=bundle.cred_private_key,
        app_id=bundle.app_id,
        counter=1,
        client_data=b"chal-1:login:user@example.com",
    )
    with pytest.raises(AttestationError) as exc:
        verify_assertion(
            assertion_b64=assertion_b64,
            client_data=other_client_data,
            public_key_pem=bundle.cred_public_key_pem,
            app_id=bundle.app_id,
            previous_counter=0,
        )
    assert exc.value.code == "ATTEST_ASSERTION_INVALID"


def test_verify_assertion_wrong_signing_key():
    bundle = build_attestation_bundle()
    other_key = ec.generate_private_key(ec.SECP256R1())
    client_data = b"chal-1:login:user@example.com"
    assertion_b64 = build_assertion_b64(
        private_key=other_key,
        app_id=bundle.app_id,
        counter=1,
        client_data=client_data,
    )
    with pytest.raises(AttestationError) as exc:
        verify_assertion(
            assertion_b64=assertion_b64,
            client_data=client_data,
            public_key_pem=bundle.cred_public_key_pem,
            app_id=bundle.app_id,
            previous_counter=0,
        )
    assert exc.value.code == "ATTEST_ASSERTION_INVALID"
