from celery import Celery

from app.core.config import REDIS_URL

celery_app = Celery(
    "breachguard",
    broker=REDIS_URL,
    backend=REDIS_URL,
    include=["app.workers.tasks"],
)
celery_app.conf.task_track_started = True