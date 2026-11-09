import os

from dotenv import find_dotenv, load_dotenv

load_dotenv(find_dotenv(usecwd=True))

DATABASE_URL = os.getenv(
    "DATABASE_URL",
    "postgresql+psycopg://breachguard:breachguard_dev@localhost:5433/breachguard",
)
REDIS_URL = os.getenv("REDIS_URL", "redis://localhost:6379/0")

ZAP_API_URL = os.getenv("ZAP_API_URL", "http://127.0.0.1:8090")
ZAP_API_KEY = os.getenv("ZAP_API_KEY", "")
SESSION_SECRET = os.getenv("SESSION_SECRET", "dev-only-insecure")