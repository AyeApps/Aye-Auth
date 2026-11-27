from pydantic import BaseModel


class ChallengeRequest(BaseModel):
    purpose: str


class ChallengeResponse(BaseModel):
    challenge: str
    expires_in: int


class AttestRegisterRequest(BaseModel):
    key_id: str
    attestation: str
    challenge: str


class AttestRegisterResponse(BaseModel):
    key_id: str
