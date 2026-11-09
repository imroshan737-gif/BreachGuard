import secrets

import redis
from passlib.context import CryptContext

from app.core.config import REDIS_URL

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")
_redis = redis.Redis.from_url(REDIS_URL, decode_responses=True)

SESSION_TTL_SECONDS = 7 * 24 * 60 * 60  # 7 days


def hash_password(password: str) -> str:
    return pwd_context.hash(password)


def verify_password(password: str, password_hash: str) -> bool:
    try:
        return pwd_context.verify(password, password_hash)
    except Exception:
        return False


def create_session(user_id: str) -> str:
    token = secrets.token_urlsafe(32)
    _redis.setex(f"session:{token}", SESSION_TTL_SECONDS, user_id)
    return token


def get_user_id_from_token(token: str) -> str | None:
    return _redis.get(f"session:{token}")


def revoke_session(token: str) -> None:
    _redis.delete(f"session:{token}")