from fastapi import APIRouter, Request, status

from app.core.limiter import limiter
from app.schemas.attest import (
    AttestRegisterRequest,
    AttestRegisterResponse,
    ChallengeRequest,
    ChallengeResponse,
)
from app.services.attest_service import AttestService

router = APIRouter()


@router.post("/challenge", response_model=ChallengeResponse, status_code=status.HTTP_200_OK)
@limiter.limit("30/minute")
async def create_challenge(request: Request, data: ChallengeRequest):
    challenge, expires_in = await AttestService.create_challenge(data.purpose)
    return ChallengeResponse(challenge=challenge, expires_in=expires_in)


@router.post("/register", response_model=AttestRegisterResponse, status_code=status.HTTP_201_CREATED)
@limiter.limit("10/minute")
async def register_key(request: Request, data: AttestRegisterRequest):
    key_id = await AttestService.register_key(
        key_id=data.key_id,
        attestation=data.attestation,
        challenge=data.challenge,
    )
    return AttestRegisterResponse(key_id=key_id)
