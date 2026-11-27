import os

os.environ.setdefault(
    "JWT_SECRET_KEY",
    "test_secret_key_for_aye_auth_minimum_32_characters_long",
)
os.environ.setdefault("APP_ENV", "test")
os.environ.setdefault("TURNSTILE_SECRET_KEY", "test_turnstile_secret")
