"""
Celery Application Initialization & Configuration for YemenScan.

Provides a robust, distributed task queue backed by Redis with
JSON serialization, task idempotency, independent configurable refresh
schedules per official security reference feed, and graceful fallback.
"""

import os
from urllib.parse import quote
from celery import Celery
from dotenv import load_dotenv

load_dotenv()


def _resolve_redis_url() -> str:
    """Intelligently resolves Redis URL, auto-adapting localhost -> redis when inside Docker, or redis -> 127.0.0.1 when on host."""
    url = os.getenv("CELERY_BROKER_URL") or os.getenv("REDIS_URL")
    redis_pwd = (os.getenv("REDIS_PASSWORD") or "").strip()
    auth_prefix = f":{quote(redis_pwd, safe='')}@" if redis_pwd else ""
    in_docker = os.path.exists("/.dockerenv")
    if not url:
        if in_docker:
            try:
                import socket
                socket.gethostbyname("redis")
                url = f"redis://{auth_prefix}redis:6379/0"
            except Exception:
                url = f"redis://{auth_prefix}127.0.0.1:6379/0"
        else:
            url = f"redis://{auth_prefix}127.0.0.1:6379/0"
    elif in_docker and ("localhost" in url or "127.0.0.1" in url):
        try:
            import socket
            socket.gethostbyname("redis")
            url = url.replace("localhost", "redis").replace("127.0.0.1", "redis")
        except Exception:
            pass
    return url


REDIS_URL = _resolve_redis_url()
RESULT_BACKEND = REDIS_URL

# Configurable independent refresh schedules per official reference source (seconds)
CISA_KEV_SYNC_INTERVAL_SECONDS = float(os.getenv("CISA_KEV_SYNC_INTERVAL_SECONDS", "86400"))       # Daily (24h)
FIRST_EPSS_SYNC_INTERVAL_SECONDS = float(os.getenv("FIRST_EPSS_SYNC_INTERVAL_SECONDS", "86400"))   # Daily (24h, independent of NVD)
NVD_REFRESH_INTERVAL_SECONDS = float(os.getenv("NVD_REFRESH_INTERVAL_SECONDS", "43200"))           # Every 12h (fast retry for incomplete + 7d TTL for Analyzed)
MITRE_CWE_CHECK_INTERVAL_SECONDS = float(os.getenv("MITRE_CWE_CHECK_INTERVAL_SECONDS", "604800"))  # Weekly release version check

celery_app = Celery(
    "yemenscan",
    broker=REDIS_URL,
    backend=RESULT_BACKEND,
    include=["core.tasks", "core.ai_analysis.integration.celery_tasks"],
)

# Celery Configuration
celery_app.conf.update(
    task_serializer="json",
    accept_content=["json"],
    result_serializer="json",
    timezone="UTC",
    enable_utc=True,
    task_track_started=True,
    task_ignore_result=True,       # Avoid result store reconnection loops in async web processes
    worker_send_task_events=True,  # Worker emits real-time events for Flower
    task_send_sent_event=False,    # Keep False to prevent web HTTP handlers from blocking
    task_time_limit=3600,          # 1 hour hard limit per scan task
    task_soft_time_limit=3300,     # 55 minutes soft limit
    worker_prefetch_multiplier=1,  # Fair task distribution among workers
    task_acks_late=True,           # Acknowledge tasks only after successful execution
    result_expires=86400,          # Task results kept in Redis for 24 hours
    beat_schedule={
        "sync-cisa-kev-daily": {
            "task": "yemenscan.tasks.sync_cisa_kev",
            "schedule": CISA_KEV_SYNC_INTERVAL_SECONDS,
        },
        "sync-first-epss-daily": {
            "task": "yemenscan.tasks.sync_first_epss",
            "schedule": FIRST_EPSS_SYNC_INTERVAL_SECONDS,
        },
        "refresh-nvd-cve-periodic": {
            "task": "yemenscan.tasks.refresh_stale_cve_enrichment",
            "schedule": NVD_REFRESH_INTERVAL_SECONDS,
        },
        "check-mitre-cwe-release": {
            "task": "yemenscan.tasks.check_mitre_cwe_release",
            "schedule": MITRE_CWE_CHECK_INTERVAL_SECONDS,
        },
    },
)


def is_celery_broker_reachable(timeout: float = 0.3) -> bool:
    """Checks if Redis broker is reachable to allow graceful fallback."""
    if os.getenv("YEMENSCAN_DISABLE_REDIS", "").lower() in ("1", "true", "yes"):
        return False
    try:
        import redis
        client = redis.Redis.from_url(REDIS_URL, socket_connect_timeout=timeout, socket_timeout=timeout)
        return bool(client.ping())
    except Exception:
        return False
