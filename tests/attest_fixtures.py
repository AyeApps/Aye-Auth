import base64
import hashlib
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Optional

import cbor2
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from app.services.app_attest import APPLE_NONCE_OID


@dataclass
class AttestBundle:
    key_id_b64: str
    attestation_b64: str
    root_cert_pem: bytes
    cred_private_key: ec.EllipticCurvePrivateKey
    cred_public_key_pem: str
    app_id: str
    now: datetime


def _build_cert(
    subject_cn: str,
    issuer_name: x509.Name,
    public_key: ec.EllipticCurvePublicKey,
    signing_key: ec.EllipticCurvePrivateKey,
    not_before: datetime,
    not_after: datetime,
    is_ca: bool = False,
    extensions: Optional[list[tuple[x509.ExtensionType, bool]]] = None,
) -> x509.Certificate:
    builder = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, subject_cn)]))
        .issuer_name(issuer_name)
        .public_key(public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before)
        .not_valid_after(not_after)
    )
    if is_ca:
        builder = builder.add_extension(
            x509.BasicConstraints(ca=True, path_length=None),
            critical=True,
        )
    if extensions:
        for ext_val, critical in extensions:
            builder = builder.add_extension(ext_val, critical=critical)
    return builder.sign(signing_key, hashes.SHA256())


def build_attestation_bundle(
    *,
    challenge: str = "test-challenge-123",
    app_id: str = "QL2URMB8X4.com.ayeapps.ayekitchen",
    environment: str = "development",
    counter: int = 0,
    fmt: str = "apple-appattest",
    override_key_id_b64: Optional[str] = None,
    override_cred_id: Optional[bytes] = None,
    override_nonce: Optional[bytes] = None,
    sign_with_other_root: bool = False,
    cred_expired: bool = False,
    now: Optional[datetime] = None,
) -> AttestBundle:
    if now is None:
        now = datetime(2026, 11, 27, 12, 0, 0, tzinfo=timezone.utc)

    root_key = ec.generate_private_key(ec.SECP256R1())
    other_root_key = ec.generate_private_key(ec.SECP256R1())
    inter_key = ec.generate_private_key(ec.SECP256R1())
    cred_key = ec.generate_private_key(ec.SECP256R1())

    root_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Fake Apple Root CA")])
    root_cert = _build_cert(
        "Fake Apple Root CA",
        root_name,
        root_key.public_key(),
        root_key,
        now - timedelta(days=365),
        now + timedelta(days=3650),
        is_ca=True,
    )

    inter_signing_key = other_root_key if sign_with_other_root else root_key
    inter_cert = _build_cert(
        "Fake Apple App Attest Intermediate",
        root_cert.subject,
        inter_key.public_key(),
        inter_signing_key,
        now - timedelta(days=30),
        now + timedelta(days=365),
        is_ca=True,
    )

    pub_x962 = cred_key.public_key().public_bytes(
        serialization.Encoding.X962,
        serialization.PublicFormat.UncompressedPoint,
    )
    computed_key_id = hashlib.sha256(pub_x962).digest()
    key_id_b64 = override_key_id_b64 or base64.b64encode(computed_key_id).decode("ascii")
    cred_id = override_cred_id if override_cred_id is not None else base64.b64decode(key_id_b64)

    rp_id_hash = hashlib.sha256(app_id.encode("utf-8")).digest()
    flags = b"\x40"
    counter_bytes = counter.to_bytes(4, "big")
    aaguid = b"appattestdevelop" if environment == "development" else b"appattest" + b"\x00" * 7
    cred_id_len = len(cred_id).to_bytes(2, "big")
    auth_data = rp_id_hash + flags + counter_bytes + aaguid + cred_id_len + cred_id

    client_data_hash = hashlib.sha256(challenge.encode("utf-8")).digest()
    nonce = override_nonce if override_nonce is not None else hashlib.sha256(auth_data + client_data_hash).digest()
    ext_der = bytes.fromhex("3024a1220420") + nonce

    cred_not_before = now - timedelta(days=10) if cred_expired else now - timedelta(hours=1)
    cred_not_after = now - timedelta(minutes=1) if cred_expired else now + timedelta(days=30)

    cred_cert = _build_cert(
        "Fake App Attest Credential",
        inter_cert.subject,
        cred_key.public_key(),
        inter_key,
        cred_not_before,
        cred_not_after,
        is_ca=False,
        extensions=[(x509.UnrecognizedExtension(APPLE_NONCE_OID, ext_der), False)],
    )

    att_obj = {
        "fmt": fmt,
        "attStmt": {
            "x5c": [
                cred_cert.public_bytes(serialization.Encoding.DER),
                inter_cert.public_bytes(serialization.Encoding.DER),
            ],
            "receipt": b"fake-apple-receipt",
        },
        "authData": auth_data,
    }
    attestation_b64 = base64.b64encode(cbor2.dumps(att_obj)).decode("ascii")
    cred_pub_pem = cred_key.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("ascii")

    return AttestBundle(
        key_id_b64=key_id_b64,
        attestation_b64=attestation_b64,
        root_cert_pem=root_cert.public_bytes(serialization.Encoding.PEM),
        cred_private_key=cred_key,
        cred_public_key_pem=cred_pub_pem,
        app_id=app_id,
        now=now,
    )


def build_assertion_b64(
    *,
    private_key: ec.EllipticCurvePrivateKey,
    app_id: str,
    counter: int,
    client_data: bytes,
) -> str:
    rp_id_hash = hashlib.sha256(app_id.encode("utf-8")).digest()
    flags = b"\x01"
    counter_bytes = counter.to_bytes(4, "big")
    auth_data = rp_id_hash + flags + counter_bytes

    client_data_hash = hashlib.sha256(client_data).digest()
    nonce = hashlib.sha256(auth_data + client_data_hash).digest()
    signature = private_key.sign(nonce, ec.ECDSA(hashes.SHA256()))

    assertion_obj = {
        "signature": signature,
        "authenticatorData": auth_data,
    }
    return base64.b64encode(cbor2.dumps(assertion_obj)).decode("ascii")
