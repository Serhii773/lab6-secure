import base64
import hashlib
import hmac
import os
import secrets

SCRYPT_N = 2 ** 17
SCRYPT_R = 8
SCRYPT_P = 1
DKLEN = 32
MAXMEM = 256 * 1024 * 1024

MIN_LENGTH = 8
MAX_LENGTH = 128  # обмеження зверху - захист від DoS довгими паролями

_COMMON_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "common_passwords.txt")
with open(_COMMON_FILE, encoding="utf-8") as f:
    COMMON_PASSWORDS = {line.strip().lower() for line in f if line.strip()}


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _scrypt(password: str, salt: bytes, n: int, r: int, p: int) -> bytes:
    return hashlib.scrypt(password.encode("utf-8"), salt=salt, n=n, r=r, p=p,
                          maxmem=MAXMEM, dklen=DKLEN)


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = _scrypt(password, salt, SCRYPT_N, SCRYPT_R, SCRYPT_P)
    return f"scrypt${SCRYPT_N}${SCRYPT_R}${SCRYPT_P}${_b64(salt)}${_b64(digest)}"


def verify_password(stored: str | None, password: str) -> bool:
    if not stored:
        # Фіктивне обчислення, щоб час відповіді не видавав, чи існує акаунт
        _scrypt(password, b"\0" * 16, SCRYPT_N, SCRYPT_R, SCRYPT_P)
        return False
    try:
        algo, n, r, p, salt_b64, hash_b64 = stored.split("$")
        if algo != "scrypt":
            return False
        expected = base64.b64decode(hash_b64)
        actual = _scrypt(password, base64.b64decode(salt_b64), int(n), int(r), int(p))
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(actual, expected)


def password_errors(password: str, email: str = "", name: str = "") -> list[str]:
    """Перевірка політики паролів. Повертає список порушень (порожній - пароль ок)."""
    errors = []
    if len(password) < MIN_LENGTH:
        errors.append(f"Пароль має містити щонайменше {MIN_LENGTH} символів.")
    if len(password) > MAX_LENGTH:
        errors.append(f"Пароль має бути не довшим за {MAX_LENGTH} символів.")
    if not any(c.isupper() for c in password):
        errors.append("Пароль має містити хоча б одну велику літеру.")
    if not any(c.islower() for c in password):
        errors.append("Пароль має містити хоча б одну малу літеру.")
    if not any(c.isdigit() for c in password):
        errors.append("Пароль має містити хоча б одну цифру.")
    if not any(not c.isalnum() and not c.isspace() for c in password):
        errors.append("Пароль має містити хоча б один спецсимвол (не літеру і не цифру).")

    low = password.lower()
    if low in COMMON_PASSWORDS:
        errors.append("Цей пароль є у списку поширених паролів - оберіть інший.")
    local = email.split("@")[0].lower() if email else ""
    if len(local) >= 4 and local in low:
        errors.append("Пароль не повинен містити ваш email.")
    if name and len(name) >= 4 and name.lower() in low:
        errors.append("Пароль не повинен містити ваше ім'я.")
    return errors
