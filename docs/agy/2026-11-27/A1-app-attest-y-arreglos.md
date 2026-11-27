Bloque A1 de aye-auth. Repo: `/Volumes/External Disk Sn-001/01-Tech/Code/aye/aye-auth`, rama `main`. Corre en paralelo con I49 de aye-kitchen (otro repo, alcances separados). Plan original: `/Volumes/External Disk Sn-001/03-Docs/Trabajo/AyeApps/AyeApps-movil-sin-Turnstile.md`. Decisiones del usuario (2026-11-27): si la atestación falla o no está disponible en un iPhone, la app dice "Entra con Apple" (sin WebView de Turnstile); los arreglos de rate limit y del refresh token duplicado van en este bloque. Claude dejó listo **solo** el certificado raíz de Apple en `app/core/certs/apple_app_attestation_root_ca.pem` (bajado de https://www.apple.com/certificateauthority/Apple_App_Attestation_Root_CA.pem, autofirmado, vence en 2045, SHA-256 `1C:B9:82:3B:A2:8B:A6:AD:2D:33:A0:06:94:1D:E2:AE:4F:51:3E:F1:D4:E8:31:B9:F7:E0:FA:7B:62:42:C9:32`).

### PROMPT PARA GEMINI — copiar desde aquí

**Bloque A1 de aye-auth: App Attest para que las apps de iPhone no necesiten Turnstile, y dos arreglos.**

**Dónde trabajas.** Solo en el repo `/Volumes/External Disk Sn-001/01-Tech/Code/aye/aye-auth` (FastAPI + Motor/MongoDB, Python 3.12), rama `main`. Todas las rutas de abajo son de ese repo. No toques ningún otro repo: la app de iPhone (aye-kitchen) la hace otro agente al mismo tiempo, con el contrato de la sección "Contrato con la app".

**Antes de escribir, lee completos:**
- `/Volumes/External Disk Sn-001/01-Tech/Code/aye/aye-auth/app/services/auth_service.py`: `verify_turnstile_token`, `_generate_token_response`, `AuthService.register` y `AuthService.authenticate`.
- `/Volumes/External Disk Sn-001/01-Tech/Code/aye/aye-auth/app/api/v1/endpoints/auth.py`, `app/api/v1/router.py`, `app/schemas/auth.py`, `app/core/config.py`, `app/core/limiter.py`, `app/core/security.py` (`create_access_token`, `create_refresh_token`), `app/db/mongodb.py` (`init_db` y cómo crea índices) y `main.py`.
- `/Volumes/External Disk Sn-001/03-Docs/Trabajo/AyeApps/AyeApps-movil-sin-Turnstile.md` (el plan).
- La guía de Apple "Validating apps that connect to your server" (https://developer.apple.com/documentation/devicecheck/validating-apps-that-connect-to-your-server). Los pasos de abajo la siguen; si algo no coincide, detente y pregunta.

**Alcance cerrado.** Solo estos archivos de `/Volumes/External Disk Sn-001/01-Tech/Code/aye/aye-auth/`:
- Nuevos:
  - `app/services/app_attest.py`: verificación pura, sin base de datos ni red.
  - `app/services/attest_service.py`: retos, llaves y Mongo.
  - `app/api/v1/endpoints/attest.py`.
  - `app/schemas/attest.py`.
  - `tests/__init__.py`, `tests/conftest.py`, `tests/attest_fixtures.py` (generador de certificados y atestaciones falsas para pruebas), `tests/test_app_attest.py` y `tests/test_security_fixes.py`.
  - `requirements-dev.txt`.
- Modificados:
  - `app/services/auth_service.py`: solo las dos líneas que llaman a `verify_turnstile_token` dentro de `register` y `authenticate`, más la función nueva `verify_human_or_device`.
  - `app/schemas/auth.py`: solo campos opcionales nuevos en `UserRegister` y `UserLogin`.
  - `app/core/config.py`: solo variables nuevas.
  - `app/core/limiter.py`.
  - `app/core/security.py`: solo agregar `jti`.
  - `app/api/v1/endpoints/auth.py`: solo usar la función de IP nueva.
  - `app/api/v1/router.py`: incluir el router nuevo.
  - `app/db/mongodb.py`: solo índices nuevos, con el mismo `try/except` que los demás.
  - `main.py`: solo registrar el manejador de `AttestationError`.
  - `requirements.txt`: agregar `cbor2` y `cryptography`.
  - `README.md`: una sección corta.
- `app/core/certs/apple_app_attestation_root_ca.pem` ya existe y **no se modifica**.

**Lo que ya existe y no cambia:**
- Turnstile para la web: si una petición no trae atestación, todo funciona exactamente como hoy.
- Google y Apple OAuth, refresh, logout, billing, webhooks, CORS.
- Los textos de error actuales.
- Los documentos ya guardados en Mongo: no escribas migraciones ni toques usuarios o tokens existentes.

**Requisitos.**

1. **Configuración** (`app/core/config.py`, en la sección "ESPECÍFICAS DEL SERVICIO"):
   - `APP_ATTEST_APP_IDS: list[str]`, con valor por defecto `["QL2URMB8X4.com.ayeapps.ayekitchen"]` (Team ID + bundle). Lleva el mismo validador `mode="before"` que acepta texto separado por comas o JSON, igual que `CORS_ORIGINS`.
   - `APP_ATTEST_ALLOW_DEVELOPMENT: bool = True`. Las compilaciones desde Xcode usan el entorno de desarrollo de Apple; TestFlight y App Store usan el de producción.
   - `APP_ATTEST_CHALLENGE_TTL_SECONDS: int = 300`.

2. **Verificación pura** (`app/services/app_attest.py`). Sin Mongo, sin red, sin `settings`: todo llega por parámetro para poder probarlo.
   - `class AttestationError(Exception)` con `code: str` y `message: str` (texto en español para la persona).
   - `@dataclass VerifiedKey`: `key_id: str`, `public_key_pem: str`, `app_id: str`, `environment: str` ("development" o "production"), `receipt_b64: str`.
   - **`verify_attestation(key_id_b64, attestation_b64, challenge, allowed_app_ids, allow_development, root_cert_pem: bytes, now) -> VerifiedKey`**. Sigue los pasos de Apple en este orden; cualquier falla lanza `AttestationError(code="ATTEST_INVALID", message="No pudimos verificar este dispositivo.")` y escribe en el log, con `logger.warning`, **cuál paso** falló (nunca la llave ni la atestación completas):
     1. Decodifica el base64 estándar y el CBOR con `cbor2`. Debe ser un mapa con `fmt == "apple-appattest"`, `attStmt` con `x5c` (lista de certificados DER: credencial primero, intermedio después) y `receipt`, y `authData` (bytes).
     2. Cadena: carga los dos certificados con `cryptography.x509`.
        - Verifica la firma del de credencial con la llave pública del intermedio, y la del intermedio con la llave pública de la raíz de `root_cert_pem`. Usa `ECDSA` con el `signature_hash_algorithm` de cada certificado.
        - Revisa que `now` caiga dentro de las fechas de validez de los dos.
     3. `clientDataHash = sha256(challenge.encode("utf-8"))` y `nonce = sha256(authData + clientDataHash)`.
     4. La extensión con OID `1.2.840.113635.100.8.2` del certificado de credencial debe existir. Su valor DER es una SEQUENCE con un elemento de contexto [1] que contiene un OCTET STRING de 32 bytes (bytes `30 24 A1 22 04 20` seguidos del nonce). Esos 32 bytes deben ser iguales a `nonce`. Parsea esa estructura de forma explícita; no busques los últimos 32 bytes a ciegas.
     5. La llave pública del certificado de credencial (P-256) en formato X9.62 sin comprimir (`PublicFormat.UncompressedPoint`): su `sha256` debe ser igual a `base64decode(key_id_b64)`.
     6. `authData`:
        - Bytes 0–31 = `rpIdHash`: debe ser igual a `sha256(app_id)` para algún `app_id` de `allowed_app_ids`. Ese es el `app_id` de la llave.
        - Byte 32 = flags.
        - Bytes 33–36 = contador big-endian, que debe ser 0.
        - Bytes 37–52 = `aaguid`: `b"appattestdevelop"` → "development" (solo si `allow_development`); `b"appattest" + 7 bytes cero` → "production". Cualquier otro valor falla.
        - Bytes 53–54 = largo de la credencial (big-endian); los siguientes son el id de la credencial, que debe ser igual a `base64decode(key_id_b64)`.
     7. Devuelve `VerifiedKey`: llave pública en PEM (`SubjectPublicKeyInfo`) y `receipt` en base64.
   - **`verify_assertion(assertion_b64, client_data: bytes, public_key_pem, app_id, previous_counter: int) -> int`**:
     1. Decodifica el base64 y el CBOR: mapa con `signature` y `authenticatorData`.
     2. `nonce = sha256(authenticatorData + sha256(client_data))`.
     3. Verifica la firma con la llave guardada: `public_key.verify(signature, nonce, ec.ECDSA(hashes.SHA256()))`.
     4. Bytes 0–31 de `authenticatorData` = `sha256(app_id)`.
     5. Contador (bytes 33–36, big-endian) > `previous_counter`.

     Devuelve el contador nuevo. Fallas: `AttestationError(code="ATTEST_ASSERTION_INVALID", message="No pudimos verificar este dispositivo.")` y en el log, el paso.

3. **Servicio con Mongo** (`app/services/attest_service.py`, clase `AttestService` con métodos `@staticmethod async`, como `AuthService`). Colecciones nuevas, sin tocar las que existen:
   - **`aye_attest_challenges`**: `{challenge, purpose, created_at, expires_at}`. Índice TTL en `expires_at` (`expireAfterSeconds=0`) e índice único en `challenge`.
   - **`aye_attest_keys`**: `{key_id, public_key_pem, counter, app_id, environment, receipt_b64, created_at, last_used_at}`. Índice único en `key_id`.

   Agrega los índices en `init_db` (`app/db/mongodb.py`), cada uno en su propio `try/except` con `logger.warning`, igual que los demás.

   Métodos:
   - **`create_challenge(purpose)`**: `purpose` es uno de "register_key", "login" o "register" (cualquier otro: `AttestationError("ATTEST_CHALLENGE_INVALID", "Solicitud de verificación inválida.")`). El reto es `secrets.token_urlsafe(32)`, con `expires_at = ahora + APP_ATTEST_CHALLENGE_TTL_SECONDS`. Devuelve el reto y los segundos de vida.
   - **`consume_challenge(challenge, purpose)`**: `find_one_and_delete` con `challenge`, `purpose` y `expires_at > ahora`. Así se usa una sola vez aunque lleguen dos peticiones juntas. Si no existe: `AttestationError("ATTEST_CHALLENGE_INVALID", "La verificación venció. Intenta de nuevo.")`.
   - **`register_key(key_id, attestation, challenge)`**:
     - `consume_challenge(challenge, "register_key")` y luego `verify_attestation` con los valores de `settings` y la raíz leída una sola vez del `.pem` (ruta relativa al archivo `app_attest.py`).
     - Guarda la llave con `counter = 0`. Si el `key_id` ya existe, responde igual con éxito, sin cambiarlo (la app pudo reintentar).
   - **`verify_request(key_id, assertion, challenge, purpose, email)`**:
     - `consume_challenge(challenge, purpose)`.
     - Busca la llave; si no existe: `AttestationError("ATTEST_KEY_UNKNOWN", "Este dispositivo necesita verificarse de nuevo.")`.
     - `client_data = f"{challenge}:{purpose}:{email.lower().strip()}".encode("utf-8")`.
     - `verify_assertion`.
     - Actualiza el contador **solo si sigue siendo menor**, con `update_one({"key_id": ..., "counter": {"$lt": nuevo}}, {"$set": {"counter": nuevo, "last_used_at": ahora}})`. Si `modified_count == 0` (otra petición lo usó): `ATTEST_ASSERTION_INVALID`.

4. **Endpoints** (`app/api/v1/endpoints/attest.py`; en `router.py`, `include_router(attest.router, prefix="/auth/attest", tags=["Device Attestation"])`). Esquemas Pydantic en `app/schemas/attest.py`:
   - **`POST /api/v1/auth/attest/challenge`**: cuerpo `{purpose}` → 200 `{challenge, expires_in}`. `@limiter.limit("30/minute")`.
   - **`POST /api/v1/auth/attest/register`**: cuerpo `{key_id, attestation, challenge}` (base64 estándar los dos primeros) → 201 `{key_id}`. `@limiter.limit("10/minute")`.

5. **Errores de atestación.** En `main.py`, un `app.add_exception_handler(AttestationError, ...)` que responde **400** con JSON `{"detail": message, "code": code, "message": message}`. `detail` es para los clientes web de siempre; `code` y `message` son para la app de iPhone, que ya lee esas llaves.

6. **Login y registro** (`app/schemas/auth.py` y `app/services/auth_service.py`):
   - En `UserRegister` y `UserLogin` agrega tres campos opcionales, nulos por defecto: `attest_key_id`, `attest_assertion` y `attest_challenge`.
   - En `auth_service.py` agrega `async def verify_human_or_device(data, purpose: str, client_ip)`:
     - Si llegan los tres campos de atestación: `await AttestService.verify_request(data.attest_key_id, data.attest_assertion, data.attest_challenge, purpose, data.email)` y regresa **sin** pedir Turnstile.
     - Si llega alguno pero no los tres: `AttestationError("ATTEST_INVALID", "No pudimos verificar este dispositivo.")`.
     - Si no llega ninguno: `await verify_turnstile_token(data.turnstile_token, ip_address=client_ip)`, exactamente como hoy.
   - En `AuthService.register` cambia **solo** la llamada a `verify_turnstile_token` por `verify_human_or_device(data, "register", client_ip)`. En `AuthService.authenticate`, lo mismo con `"login"`. Nada más de esas funciones cambia.

7. **Rate limit por persona** (`app/core/limiter.py`):
   - Agrega `def get_client_ip(request) -> str`: el header `cf-connecting-ip` si viene; si no, `get_remote_address(request)`.
   - El `Limiter` usa `key_func=get_client_ip`.
   - En `app/api/v1/endpoints/auth.py`, las dos líneas que hoy arman `client_ip` usan `get_client_ip(request)`.
   - En el README, una nota: el header solo es confiable si el servidor solo acepta tráfico que pasa por Cloudflare.

8. **Refresh token duplicado** (`app/core/security.py`): agrega `"jti": secrets.token_urlsafe(16)` al payload de `create_access_token` y de `create_refresh_token`. Así dos tokens del mismo usuario en el mismo segundo ya no son idénticos y `insert_one` en `aye_refresh_tokens` no choca con el índice único (hoy eso da error 500).

9. **Dependencias.**
   - En `requirements.txt` agrega `cbor2==5.6.5` y `cryptography>=43,<46`. Antes revisa que no choquen con lo que ya instala `python-jose[cryptography]`.
   - `requirements-dev.txt` nuevo con `-r requirements.txt`, `pytest==8.3.4` y `pytest-asyncio==0.25.0`.

10. **Pruebas** (no hay ninguna hoy; nada de Mongo real ni de red: solo las funciones puras y monkeypatch).
    - **`tests/attest_fixtures.py`**: arma con `cryptography` una raíz falsa, un intermedio y un certificado de credencial P-256 con la extensión `1.2.840.113635.100.8.2` (los bytes del paso 4, con `x509.UnrecognizedExtension`). Arma `authData` como en el paso 6 y el CBOR con `cbor2`. También firma aserciones con la llave privada de prueba. Así las pruebas no dependen de un iPhone.
    - **`tests/test_app_attest.py`**:
      - Atestación válida en desarrollo y en producción.
      - Desarrollo rechazada con `allow_development=False`.
      - Rechazos: nonce distinto (otro reto), `rpIdHash` de otra app, contador distinto de 0, `key_id` que no corresponde a la llave, cadena firmada por otra raíz, certificado vencido, `fmt` equivocado y base64 o CBOR inválidos.
      - Aserción válida, con contador menor o igual, con `client_data` distinto (otro correo o otro propósito) y con firma de otra llave.
    - **`tests/test_security_fixes.py`**:
      - Dos `create_refresh_token("u1")` seguidos dan textos distintos y los dos tienen `jti`.
      - `get_client_ip` con y sin `cf-connecting-ip`.
      - `verify_human_or_device`: con los tres campos llama a `AttestService.verify_request` y no a Turnstile; sin ninguno llama a Turnstile; con uno solo lanza `ATTEST_INVALID`. Usa monkeypatch.
    - `tests/conftest.py` pone las variables mínimas de entorno (por ejemplo `JWT_SECRET_KEY` de 32+ caracteres) antes de importar `app`.

11. **README** (`/Volumes/External Disk Sn-001/01-Tech/Code/aye/aye-auth/README.md`): una sección "App Attest (apps de iPhone)" con:
    - El flujo en 4 pasos: reto, registro de llave, reto por login o registro, y aserción.
    - El formato de `client_data`.
    - Las 3 variables nuevas.
    - Los códigos de error.
    - La nota del rate limit.

**Contrato con la app** (I49 de aye-kitchen lo usa tal cual; no lo cambies):
- Retos: `POST /api/v1/auth/attest/challenge` con `{"purpose": "register_key"|"login"|"register"}` → `{"challenge": "...", "expires_in": 300}`.
- Llave: `POST /api/v1/auth/attest/register` con `{"key_id": "<base64>", "attestation": "<base64>", "challenge": "..."}` → 201 `{"key_id": "..."}`. `clientDataHash` = sha256 del reto en UTF-8.
- Login y registro: los campos de siempre más `attest_key_id`, `attest_assertion` (base64) y `attest_challenge`. `clientDataHash` = sha256 de `"<reto>:<login|register>:<correo en minúsculas y sin espacios>"` en UTF-8.
- Errores: 400 `{"detail", "code", "message"}` con `code` en `ATTEST_INVALID`, `ATTEST_ASSERTION_INVALID`, `ATTEST_KEY_UNKNOWN` o `ATTEST_CHALLENGE_INVALID`.

**Criterios de aceptación.**
1. Desde `/Volumes/External Disk Sn-001/01-Tech/Code/aye/aye-auth`, con un entorno nuevo (`python3 -m venv .venv-test && .venv-test/bin/pip install -r requirements-dev.txt`), `.venv-test/bin/pytest -q` pasa. Después borra `.venv-test`.
2. `git status` solo muestra los archivos del alcance. El `.pem` no cambió.
3. Una petición de login o registro sin campos de atestación pasa exactamente por el mismo código de Turnstile que antes.
4. Nada escribe ni migra documentos existentes. Solo se agregan colecciones e índices nuevos.
5. No corras nada contra la base de producción ni hagas deploy. El deploy lo hace el usuario después de la auditoría de Claude.

Si algo choca con el alcance o con el contrato (una dependencia, un tipo, un paso de Apple que no cuadra), detente y pregunta en vez de cambiar código fuera del alcance. No dejes scripts de ayuda: bórralos. No reviertas cambios que veas en archivos fuera de tu alcance (otro agente puede estar trabajando).

### FIN DEL PROMPT PARA GEMINI
