from app.core.security import _redis

LIMITS = {
    "scans_per_hour": 5,
    "scans_per_day": 20,
    "active_scans_per_day": 3,  # the slower, attack-style ZAP scans
}


def _bump(key: str, ttl: int) -> int:
    pipe = _redis.pipeline()
    pipe.incr(key)
    pipe.expire(key, ttl, nx=True)
    count, _ = pipe.execute()
    return count


def check_and_consume(user_id: str, active: bool) -> str | None:
    """Returns an error message if over quota, else None (and consumes one unit)."""
    hour = _bump(f"quota:hour:{user_id}", 3600)
    if hour > LIMITS["scans_per_hour"]:
        return f"You can run at most {LIMITS['scans_per_hour']} scans per hour. Try again later."

    day = _bump(f"quota:day:{user_id}", 86400)
    if day > LIMITS["scans_per_day"]:
        return f"You can run at most {LIMITS['scans_per_day']} scans per day. Try again tomorrow."

    if active:
        active_day = _bump(f"quota:active:{user_id}", 86400)
        if active_day > LIMITS["active_scans_per_day"]:
            return (
                f"You can run at most {LIMITS['active_scans_per_day']} active "
                "(slower, attack-style) scans per day. Try again tomorrow."
            )
    return None