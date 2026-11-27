import secrets
from datetime import datetime, timedelta, timezone
from pathlib import Path

from app.core.config import settings
from app.db.mongodb import get_database
from app.services.app_attest import AttestationError, verify_assertion, verify_attestation

_ROOT_CERT_PATH = (
    Path(__file__).resolve().parent.parent / "core" / "certs" / "apple_app_attestation_root_ca.pem"
)
_ROOT_CERT_PEM = _ROOT_CERT_PATH.read_bytes()

_VALID_PURPOSES = {"register_key", "login", "register"}


class AttestService:
    """Servicio de retos y llaves de App Attest respaldado por MongoDB."""

    @staticmethod
    async def create_challenge(purpose: str) -> tuple[str, int]:
        if purpose not in _VALID_PURPOSES:
            raise AttestationError(
                code="ATTEST_CHALLENGE_INVALID",
                message="Solicitud de verificación inválida.",
            )

        db = get_database()
        challenge = secrets.token_urlsafe(32)
        now = datetime.now(timezone.utc)
        ttl = settings.APP_ATTEST_CHALLENGE_TTL_SECONDS
        expires_at = now + timedelta(seconds=ttl)

        await db.aye_attest_challenges.insert_one({
            "challenge": challenge,
            "purpose": purpose,
            "created_at": now,
            "expires_at": expires_at,
        })
        return challenge, ttl

    @staticmethod
    async def consume_challenge(challenge: str, purpose: str) -> None:
        db = get_database()
        now = datetime.now(timezone.utc)
        doc = await db.aye_attest_challenges.find_one_and_delete({
            "challenge": challenge,
            "purpose": purpose,
            "expires_at": {"$gt": now},
        })
        if not doc:
            raise AttestationError(
                code="ATTEST_CHALLENGE_INVALID",
                message="La verificación venció. Intenta de nuevo.",
            )

    @staticmethod
    async def register_key(key_id: str, attestation: str, challenge: str) -> str:
        await AttestService.consume_challenge(challenge, "register_key")

        app_ids = (
            settings.APP_ATTEST_APP_IDS
            if isinstance(settings.APP_ATTEST_APP_IDS, list)
            else [settings.APP_ATTEST_APP_IDS]
        )
        verified = verify_attestation(
            key_id_b64=key_id,
            attestation_b64=attestation,
            challenge=challenge,
            allowed_app_ids=app_ids,
            allow_development=settings.APP_ATTEST_ALLOW_DEVELOPMENT,
            root_cert_pem=_ROOT_CERT_PEM,
        )

        db = get_database()
        now = datetime.now(timezone.utc)
        await db.aye_attest_keys.update_one(
            {"key_id": verified.key_id},
            {
                "$setOnInsert": {
                    "key_id": verified.key_id,
                    "public_key_pem": verified.public_key_pem,
                    "counter": 0,
                    "app_id": verified.app_id,
                    "environment": verified.environment,
                    "receipt_b64": verified.receipt_b64,
                    "created_at": now,
                    "last_used_at": now,
                }
            },
            upsert=True,
        )
        return verified.key_id

    @staticmethod
    async def verify_request(
        key_id: str,
        assertion: str,
        challenge: str,
        purpose: str,
        email: str,
    ) -> None:
        await AttestService.consume_challenge(challenge, purpose)

        db = get_database()
        key_doc = await db.aye_attest_keys.find_one({"key_id": key_id})
        if not key_doc:
            raise AttestationError(
                code="ATTEST_KEY_UNKNOWN",
                message="Este dispositivo necesita verificarse de nuevo.",
            )

        client_data = f"{challenge}:{purpose}:{email.lower().strip()}".encode("utf-8")
        new_counter = verify_assertion(
            assertion_b64=assertion,
            client_data=client_data,
            public_key_pem=key_doc["public_key_pem"],
            app_id=key_doc["app_id"],
            previous_counter=key_doc["counter"],
        )

        now = datetime.now(timezone.utc)
        result = await db.aye_attest_keys.update_one(
            {"key_id": key_id, "counter": {"$lt": new_counter}},
            {"$set": {"counter": new_counter, "last_used_at": now}},
        )
        if result.modified_count == 0:
            raise AttestationError(
                code="ATTEST_ASSERTION_INVALID",
                message="No pudimos verificar este dispositivo.",
            )
