"""Tek-admin login icin parola hashleme ve JWT yardimcilari.

Bu bir bitirme projesi oldugu icin coklu kullanici/kayit sistemi yok:
tek bir admin hesabi var (app/core/config.py: ADMIN_USERNAME/ADMIN_PASSWORD).
Yine de parolayi duz metin karsilastirmak yerine bcrypt ile hashleyip
dogrulamak, hem zamanlama saldirilarina karsi daha guvenli hem de bir
pentest/guvenlik projesinde beklenen asgari pratik.
"""

import bcrypt
import jwt

from app.core.config import JWT_ALGORITHM, JWT_EXPIRE_MINUTES, JWT_SECRET_KEY
from datetime import datetime, timedelta, timezone


def hash_password(plain_password: str) -> str:
    return bcrypt.hashpw(plain_password.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")


def verify_password(plain_password: str, hashed_password: str) -> bool:
    try:
        return bcrypt.checkpw(plain_password.encode("utf-8"), hashed_password.encode("utf-8"))
    except Exception:
        return False


def create_access_token(username: str) -> str:
    now = datetime.now(timezone.utc)
    payload = {
        "sub": username,
        "iat": now,
        "exp": now + timedelta(minutes=JWT_EXPIRE_MINUTES),
    }
    return jwt.encode(payload, JWT_SECRET_KEY, algorithm=JWT_ALGORITHM)


class InvalidTokenError(Exception):
    pass


def decode_access_token(token: str) -> str:
    """Returns the username (``sub`` claim) if the token is valid, otherwise
    raises InvalidTokenError (covers expired, malformed, and bad-signature
    tokens alike - the caller doesn't need to distinguish them)."""
    try:
        payload = jwt.decode(token, JWT_SECRET_KEY, algorithms=[JWT_ALGORITHM])
    except jwt.PyJWTError as e:
        raise InvalidTokenError(str(e)) from e

    username = payload.get("sub")
    if not username:
        raise InvalidTokenError("token has no subject")
    return username
