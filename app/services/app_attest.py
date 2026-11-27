import base64
import hashlib
import hmac
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Optional

import cbor2
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from app.core.logging import logger

APPLE_NONCE_OID = x509.ObjectIdentifier("1.2.840.113635.100.8.2")
_AAGUID_DEV = b"appattestdevelop"
_AAGUID_PROD = b"appattest" + b"\x00" * 7


class AttestationError(Exception):
    """Error de verificación de dispositivo (App Attest)."""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        self.message = message
        super().__init__(message)


@dataclass(frozen=True)
class VerifiedKey:
    """Llave pública de App Attest verificada."""

    key_id: str
    public_key_pem: str
    app_id: str
    environment: str
    receipt_b64: str


def _fail_attest(step: str) -> AttestationError:
    logger.warning(f"[AppAttest] Fallo en verify_attestation ({step})")
    return AttestationError(
        code="ATTEST_INVALID",
        message="No pudimos verificar este dispositivo.",
    )


def _fail_assert(step: str) -> AttestationError:
    logger.warning(f"[AppAttest] Fallo en verify_assertion ({step})")
    return AttestationError(
        code="ATTEST_ASSERTION_INVALID",
        message="No pudimos verificar este dispositivo.",
    )


def _read_der_tlv(data: bytes, offset: int) -> tuple[int, bytes, int]:
    if offset >= len(data):
        raise ValueError("Fin inesperado de datos DER")
    tag = data[offset]
    offset += 1
    if offset >= len(data):
        raise ValueError("Falta longitud DER")
    length_byte = data[offset]
    offset += 1
    if length_byte < 0x80:
        length = length_byte
    else:
        num_bytes = length_byte & 0x7F
        if num_bytes == 0 or offset + num_bytes > len(data):
            raise ValueError("Longitud DER inválida")
        length = int.from_bytes(data[offset : offset + num_bytes], "big")
        offset += num_bytes
    if offset + length > len(data):
        raise ValueError("Valor DER truncado")
    return tag, data[offset : offset + length], offset + length


def _extract_nonce_from_extension(der_bytes: bytes) -> bytes:
    seq_tag, seq_val, seq_end = _read_der_tlv(der_bytes, 0)
    if seq_tag != 0x30 or seq_end != len(der_bytes):
        raise ValueError("La extensión no es una SEQUENCE DER válida")
    pos = 0
    while pos < len(seq_val):
        tag, val, pos = _read_der_tlv(seq_val, pos)
        if tag == 0xA1:
            oct_tag, oct_val, oct_end = _read_der_tlv(val, 0)
            if oct_tag != 0x04 or oct_end != len(val) or len(oct_val) != 32:
                raise ValueError("El elemento [1] no contiene un OCTET STRING de 32 bytes")
            return oct_val
    raise ValueError("Elemento de contexto [1] no encontrado en SEQUENCE")


def _verify_ec_cert_signature(
    cert: x509.Certificate,
    issuer_cert: x509.Certificate,
) -> None:
    issuer_pub = issuer_cert.public_key()
    if not isinstance(issuer_pub, ec.EllipticCurvePublicKey):
        raise ValueError("La llave del emisor no es EC")
    hash_alg = cert.signature_hash_algorithm
    if hash_alg is None:
        raise ValueError("El certificado no tiene algoritmo de hash de firma")
    issuer_pub.verify(
        cert.signature,
        cert.tbs_certificate_bytes,
        ec.ECDSA(hash_alg),
    )


def verify_attestation(
    key_id_b64: str,
    attestation_b64: str,
    challenge: str,
    allowed_app_ids: list[str],
    allow_development: bool,
    root_cert_pem: bytes,
    now: Optional[datetime] = None,
) -> VerifiedKey:
    """Verifica una atestación inicial de Apple App Attest."""
    if now is None:
        now = datetime.now(timezone.utc)

    # Paso 1: Base64 + CBOR
    try:
        key_id_bytes = base64.b64decode(key_id_b64, validate=True)
        attestation_bytes = base64.b64decode(attestation_b64, validate=True)
        att_obj = cbor2.loads(attestation_bytes)
    except Exception:
        raise _fail_attest("paso 1: base64/CBOR inválido")

    if not isinstance(att_obj, dict) or att_obj.get("fmt") != "apple-appattest":
        raise _fail_attest("paso 1: fmt inválido")

    att_stmt = att_obj.get("attStmt")
    auth_data = att_obj.get("authData")
    if not isinstance(att_stmt, dict) or not isinstance(auth_data, bytes):
        raise _fail_attest("paso 1: attStmt o authData inválidos")

    x5c = att_stmt.get("x5c")
    receipt = att_stmt.get("receipt")
    if (
        not isinstance(x5c, list)
        or len(x5c) != 2
        or not all(isinstance(c, bytes) for c in x5c)
        or not isinstance(receipt, bytes)
    ):
        raise _fail_attest("paso 1: x5c o receipt inválidos")

    # Paso 2: Cadena de certificados y vigencia
    try:
        cred_cert = x509.load_der_x509_certificate(x5c[0])
        inter_cert = x509.load_der_x509_certificate(x5c[1])
        root_cert = x509.load_pem_x509_certificate(root_cert_pem)
        _verify_ec_cert_signature(cred_cert, inter_cert)
        _verify_ec_cert_signature(inter_cert, root_cert)
    except Exception:
        raise _fail_attest("paso 2: cadena de certificados inválida")

    if not (cred_cert.not_valid_before_utc <= now <= cred_cert.not_valid_after_utc):
        raise _fail_attest("paso 2: certificado de credencial fuera de vigencia")
    if not (inter_cert.not_valid_before_utc <= now <= inter_cert.not_valid_after_utc):
        raise _fail_attest("paso 2: certificado intermedio fuera de vigencia")

    # Paso 3: clientDataHash y nonce
    client_data_hash = hashlib.sha256(challenge.encode("utf-8")).digest()
    nonce = hashlib.sha256(auth_data + client_data_hash).digest()

    # Paso 4: Extensión 1.2.840.113635.100.8.2
    try:
        ext = cred_cert.extensions.get_extension_for_oid(APPLE_NONCE_OID)
        ext_raw = ext.value.value  # type: ignore[attr-defined]
        ext_nonce = _extract_nonce_from_extension(ext_raw)
    except Exception:
        raise _fail_attest("paso 4: extensión nonce inválida o ausente")

    if not hmac.compare_digest(ext_nonce, nonce):
        raise _fail_attest("paso 4: nonce no coincide")

    # Paso 5: Llave pública P-256 == key_id
    cred_pub = cred_cert.public_key()
    if not isinstance(cred_pub, ec.EllipticCurvePublicKey):
        raise _fail_attest("paso 5: llave pública no es EC")

    try:
        pub_x962 = cred_pub.public_bytes(
            serialization.Encoding.X962,
            serialization.PublicFormat.UncompressedPoint,
        )
    except Exception:
        raise _fail_attest("paso 5: error exportando llave X9.62")

    if not hmac.compare_digest(hashlib.sha256(pub_x962).digest(), key_id_bytes):
        raise _fail_attest("paso 5: sha256 de llave pública no coincide con key_id")

    # Paso 6: authData
    if len(auth_data) < 55:
        raise _fail_attest("paso 6: authData demasiado corto")

    rp_id_hash = auth_data[0:32]
    matched_app_id: Optional[str] = None
    for app_id in allowed_app_ids:
        expected_hash = hashlib.sha256(app_id.encode("utf-8")).digest()
        if hmac.compare_digest(rp_id_hash, expected_hash):
            matched_app_id = app_id
            break
    if matched_app_id is None:
        raise _fail_attest("paso 6: rpIdHash no coincide con ninguna app permitida")

    counter = int.from_bytes(auth_data[33:37], "big")
    if counter != 0:
        raise _fail_attest("paso 6: contador inicial distinto de 0")

    aaguid = auth_data[37:53]
    if aaguid == _AAGUID_DEV:
        if not allow_development:
            raise _fail_attest("paso 6: entorno development no permitido")
        environment = "development"
    elif aaguid == _AAGUID_PROD:
        environment = "production"
    else:
        raise _fail_attest("paso 6: aaguid inválido")

    cred_id_len = int.from_bytes(auth_data[53:55], "big")
    if len(auth_data) < 55 + cred_id_len:
        raise _fail_attest("paso 6: cred_id truncado en authData")

    cred_id = auth_data[55 : 55 + cred_id_len]
    if not hmac.compare_digest(cred_id, key_id_bytes):
        raise _fail_attest("paso 6: credential_id no coincide con key_id")

    # Paso 7: PEM y receipt
    public_key_pem = cred_pub.public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("ascii")
    receipt_b64 = base64.b64encode(receipt).decode("ascii")

    return VerifiedKey(
        key_id=key_id_b64,
        public_key_pem=public_key_pem,
        app_id=matched_app_id,
        environment=environment,
        receipt_b64=receipt_b64,
    )


def verify_assertion(
    assertion_b64: str,
    client_data: bytes,
    public_key_pem: str,
    app_id: str,
    previous_counter: int,
) -> int:
    """Verifica una aserción de Apple App Attest y devuelve el nuevo contador."""
    # Paso 1: Base64 + CBOR
    try:
        assertion_bytes = base64.b64decode(assertion_b64, validate=True)
        obj = cbor2.loads(assertion_bytes)
    except Exception:
        raise _fail_assert("paso 1: base64/CBOR inválido")

    if not isinstance(obj, dict):
        raise _fail_assert("paso 1: CBOR no es mapa")

    signature = obj.get("signature")
    auth_data = obj.get("authenticatorData")
    if not isinstance(signature, bytes) or not isinstance(auth_data, bytes) or len(auth_data) < 37:
        raise _fail_assert("paso 1: signature o authenticatorData inválidos")

    # Paso 2: nonce
    client_data_hash = hashlib.sha256(client_data).digest()
    nonce = hashlib.sha256(auth_data + client_data_hash).digest()

    # Paso 3: Firma ECDSA
    try:
        public_key = serialization.load_pem_public_key(public_key_pem.encode("ascii"))
        if not isinstance(public_key, ec.EllipticCurvePublicKey):
            raise ValueError("Llave guardada no es EC")
        public_key.verify(signature, nonce, ec.ECDSA(hashes.SHA256()))
    except Exception:
        raise _fail_assert("paso 3: firma inválida")

    # Paso 4: rpIdHash
    expected_rp_id_hash = hashlib.sha256(app_id.encode("utf-8")).digest()
    if not hmac.compare_digest(auth_data[0:32], expected_rp_id_hash):
        raise _fail_assert("paso 4: rpIdHash no coincide")

    # Paso 5: Contador creciente
    new_counter = int.from_bytes(auth_data[33:37], "big")
    if new_counter <= previous_counter:
        raise _fail_assert("paso 5: contador no incrementado")

    return new_counter
