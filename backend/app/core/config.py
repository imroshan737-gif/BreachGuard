import os

from dotenv import find_dotenv, load_dotenv

load_dotenv(find_dotenv(usecwd=True))

DATABASE_URL = os.getenv(
    "DATABASE_URL",
    "postgresql+psycopg://breachguard:breachguard_dev@localhost:5433/breachguard",
)
REDIS_URL = os.getenv("REDIS_URL", "redis://localhost:6379/0")