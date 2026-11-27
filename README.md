# AyeAuth — Central Identity & Access Management Service

![FastAPI](https://img.shields.io/badge/FastAPI-0.115+-009688?style=flat-square&logo=fastapi&logoColor=white)
![Python](https://img.shields.io/badge/Python-3.13+-3776AB?style=flat-square&logo=python&logoColor=white)
![MongoDB](https://img.shields.io/badge/MongoDB-Motor_Async-47A248?style=flat-square&logo=mongodb&logoColor=white)
![JWT](https://img.shields.io/badge/JWT-HS256_with_JTI-black?style=flat-square&logo=jsonwebtokens&logoColor=white)
![Cloudflare](https://img.shields.io/badge/Bot_Defense-Cloudflare_Turnstile-F38020?style=flat-square&logo=cloudflare&logoColor=white)

**AyeAuth** es el microservicio centralizado de autenticación, identidad y control de acceso del ecosistema **AyeApps**. Gestiona el registro, inicio de sesión (email/contraseña, Google y Apple), emisión y rotación de tokens JWT, control de rate limiting y permisos granulares (`apps_access`) para todas las aplicaciones satélite (`AyeTasks`, `AyeFinance`, `AyeVideoDownloader`).

---

## Por qué este Stack

- **FastAPI + Python 3.13 (Async I/O):** La autenticación es el punto de entrada crítico de todas las peticiones. FastAPI ofrece rendimiento asíncrono puro, serialización ultrarrápida con `orjson` y validación tipada estricta con Pydantic v2, manteniendo la latencia de verificación en < 10ms.
- **Motor + MongoDB (`aye_identity`):** Persistencia no relacional asíncrona optimizada para perfiles de usuario polimórficos (múltiples proveedores OAuth, flags dinámicos de acceso por app) y colecciones con índices TTL automáticos para revocación de tokens (`revoked_tokens`).
- **JWT con JTI & Refresh Token Rotation:** Modelo de tokens stateless con Access Token corto (60 min) y Refresh Token de 30 días. La inclusión de un `jti` (JWT ID único) permite revocación instantánea en logout sin requerir consultas de base de datos en cada request downstream.
- **Validación Criptográfica OAuth:** Verificación directa de firmas contra Google Auth SDK y JWKS públicos de Apple sin depender de intermediarios propietarios.
- **Cloudflare Turnstile + SlowAPI:** Protección nativa contra bots, credential stuffing y ataques de fuerza bruta en endpoints sensibles de login/registro.

---

## Flujo de Autenticación en el Ecosistema

```mermaid
sequenceDiagram
    autonumber
    actor User as Usuario
    participant Client as Cliente (Web / Mobile)
    participant Auth as AyeAuth (:8000)
    participant Mongo as MongoDB (aye_identity)
    participant Satellite as Microservicio Satélite (:8001..8003)

    User->>Client: Inicia sesión (Credenciales / Google / Apple)
    Client->>Auth: POST /api/v1/auth/login
    Auth->>Mongo: Valida credenciales & estado de cuenta
    Auth-->>Client: Access Token (JWT + JTI) + Refresh Token
    
    Note over Client,Satellite: Peticiones autenticadas downstream
    Client->>Satellite: Request con Bearer Token
    Satellite->>Satellite: Valida firma JWT localmente con clave compartida
    Satellite->>Satellite: Auto-aprovisiona usuario si es su primer acceso
    Satellite-->>Client: Respuesta 200 OK
```

---

## Estructura del Proyecto

```
aye-auth/
├── app/
│   ├── api/
│   │   └── v1/
│   │       ├── endpoints/
│   │       │   ├── auth.py          # Login, registro, refresh, OAuth callbacks, logout
│   │       │   └── users.py         # Perfil (/me), actualización y eliminación de cuenta
│   │       └── router.py            # Enrutador v1
│   ├── core/
│   │   ├── config.py                # Variables de entorno y settings Pydantic
│   │   ├── deps.py                  # Inyección de dependencias (current_user, token)
│   │   ├── limiter.py               # Configuración SlowAPI rate limiting
│   │   ├── logging.py               # Logger estructurado
│   │   ├── middleware.py            # Request ID y Security Headers
│   │   └── security.py              # Hash bcrypt, cifrado y firmado de JWT
│   ├── db/
│   │   └── mongodb.py               # Conexión y ciclo de vida Motor
│   ├── models/
│   │   ├── revoked_token.py         # Modelo con TTL index
│   │   └── user.py                  # Modelo AyeUser, AuthProviders, AppsAccess
│   └── schemas/
│       ├── auth.py                  # Schemas Pydantic de entrada/salida
│       └── user.py                  # DTOs de usuario
├── Dockerfile                       # Multi-stage non-root container
├── requirements.txt                 # Dependencias congeladas
└── main.py                          # Entrypoint FastAPI con Lifespan
```

---

## Variables de Entorno (.env.example)

| Variable | Tipo | Descripción | Ejemplo / Default |
| :--- | :--- | :--- | :--- |
| `APP_NAME` | String | Nombre del servicio | `AyeAuth` |
| `APP_ENV` | String | Entorno (`development` / `production`) | `development` |
| `PORT` | Integer | Puerto de escucha | `8000` |
| `MONGODB_URL` | String | URI de conexión a MongoDB | `mongodb://localhost:27017/aye_identity` |
| `DATABASE_NAME` | String | Nombre de la base de datos de identidad | `aye_identity` |
| `JWT_SECRET_KEY` | String | Clave secreta para firmar tokens (mín. 32 chars) | `tu_clave_secreta_minimo_32_caracteres` |
| `JWT_ALGORITHM` | String | Algoritmo criptográfico | `HS256` |
| `ACCESS_TOKEN_EXPIRE_MINUTES` | Integer | Tiempo de vida del access token | `60` |
| `REFRESH_TOKEN_EXPIRE_DAYS` | Integer | Tiempo de vida del refresh token | `30` |
| `CORS_ORIGINS` | JSON Array | Orígenes permitidos para peticiones CORS | `["http://localhost:3000"]` |
| `GOOGLE_CLIENT_IDS` | JSON Array | Client IDs autorizados para Google Sign-In | `["...apps.googleusercontent.com"]` |
| `APPLE_CLIENT_IDS` | JSON Array | Client / Service IDs autorizados para Apple Sign-In | `["com.ayeapps.auth"]` |
| `TURNSTILE_SECRET_KEY` | String | Clave secreta de Cloudflare Turnstile | `1x00000000000000000000AA` |

---

## Inicio Rápido

### Prerrequisitos
- Python 3.13+
- MongoDB 7+ corriendo localmente o vía Docker

### 1. Entorno Virtual e Instalación
```bash
# Crear y activar entorno virtual
python3.13 -m venv venv
source venv/bin/activate

# Instalar dependencias
pip install -r requirements.txt
```

### 2. Configuración
```bash
cp .env.example .env
# Ajusta tus variables en .env si es necesario
```

### 3. Ejecución en Desarrollo
```bash
uvicorn main:app --reload --port 8000
```

- **Swagger UI interactivo:** [`http://localhost:8000/docs`](http://localhost:8000/docs)
- **Health check:** [`http://localhost:8000/health`](http://localhost:8000/health)

### 4. Ejecución con Docker
```bash
docker build -t aye-auth:latest .
docker run -p 8000:8000 --env-file .env aye-auth:latest
```

---

## Endpoints Principales

| Método | Endpoint | Descripción | Auth Requerida |
| :--- | :--- | :--- | :---: |
| `POST` | `/api/v1/auth/register` | Registro con email, contraseña y Turnstile token | No |
| `POST` | `/api/v1/auth/login` | Login con credenciales locales | No |
| `POST` | `/api/v1/auth/google` | Autenticación con Google ID Token | No |
| `POST` | `/api/v1/auth/apple` | Autenticación con Apple Identity Token | No |
| `POST` | `/api/v1/auth/refresh` | Rotación y renovación de Access Token | Sí (Refresh Token) |
| `POST` | `/api/v1/auth/logout` | Invalida el token actual en `revoked_tokens` | Sí (Bearer) |
| `GET` | `/api/v1/users/me` | Obtiene el perfil del usuario autenticado | Sí (Bearer) |
| `DELETE`| `/api/v1/users/me` | Elimina la cuenta y revoca sesiones activas | Sí (Bearer) |

---

## App Attest (apps de iPhone)

Las apps nativas de iOS usan Apple App Attest en lugar de Cloudflare Turnstile para `/api/v1/auth/register` y `/api/v1/auth/login`. Si una petición no incluye campos de atestación, se valida Turnstile como siempre.

### Flujo en 4 pasos

1. **Reto de registro:** La app solicita `POST /api/v1/auth/attest/challenge` con `{"purpose": "register_key"}` y recibe `{"challenge": "...", "expires_in": 300}`.
2. **Registro de llave:** La app genera la llave en el dispositivo, llama `attestKey` con `sha256(challenge)` y envía `POST /api/v1/auth/attest/register` con `{"key_id", "attestation", "challenge"}` (ambos primeros en base64 estándar) → `201 {"key_id": "..."}`.
3. **Reto por login o registro:** Antes de cada `/login` o `/register`, la app solicita `POST /api/v1/auth/attest/challenge` con `{"purpose": "login"}` o `{"purpose": "register"}`.
4. **Aserción:** La app firma `sha256(client_data)` con `generateAssertion` y envía `attest_key_id`, `attest_assertion` (base64) y `attest_challenge` junto con los campos normales de login/registro.

### Formato de `client_data`

- Para registro de llave (`/attest/register`): `<challenge>` en UTF-8 (`clientDataHash = sha256(challenge)`).
- Para `/login` y `/register`: `"<challenge>:<login|register>:<correo en minúsculas y sin espacios>"` en UTF-8 (`clientDataHash = sha256(client_data)`).

### Variables de entorno nuevas

| Variable | Tipo | Descripción | Default |
| :--- | :--- | :--- | :--- |
| `APP_ATTEST_APP_IDS` | JSON Array / CSV | App IDs permitidos (`TEAMID.bundle_id`) | `["QL2URMB8X4.com.ayeapps.ayekitchen"]` |
| `APP_ATTEST_ALLOW_DEVELOPMENT` | Boolean | Permite entorno `appattestdevelop` (Xcode) | `true` |
| `APP_ATTEST_CHALLENGE_TTL_SECONDS` | Integer | Tiempo de vida de los retos en segundos | `300` |

### Códigos de error (`400 Bad Request`)

Las fallas de atestación responden `400` con `{"detail", "code", "message"}`:
- `ATTEST_INVALID`: Atestación inicial inválida o campos incompletos.
- `ATTEST_ASSERTION_INVALID`: Aserción inválida, contador no creciente o `client_data` incorrecto.
- `ATTEST_KEY_UNKNOWN`: El `key_id` no está registrado; el dispositivo debe volver a registrar su llave.
- `ATTEST_CHALLENGE_INVALID`: Reto vencido, ya usado o propósito inválido.

### Nota sobre Rate Limit

`SlowAPI` identifica al cliente usando `get_client_ip(request)`, que prioriza el header `cf-connecting-ip` sobre la IP de conexión directa. Este header solo es confiable si el servidor acepta tráfico exclusivamente a través de Cloudflare.
